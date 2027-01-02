import { readFileSync } from "node:fs";

// A credential word. The suffix of `secret` (`secret_key`, `secretary`) is taken whole by a lookahead and consumed by its
// backreference, so a long run of word characters is never given back and read again (283-S1-2).
const CREDENTIAL_WORD = String.raw`(bearer|token|api[_-]?key|password|passwd|pwd|secret(?=([_-]?[A-Za-z_-]*))\2)`;
// The same words without the two this change adds, for the pass that finds every value main hid (283-R1-1).
const CREDENTIAL_WORD_MAIN = String.raw`(bearer|token|api[_-]?key|password|secret(?=([_-]?[A-Za-z_-]*))\2)`;
const CREDENTIAL_SEPARATOR = /["'\s:=]/;

// GitLab #1848: vendor key formats, the alternatives the pentest writer's VENDOR_KEY reads (src/pentest/report.ts,
// GitLab #2011), plus SendGrid. Each needs its full minimum length after the prefix (a bounded lookahead), then
// takes the rest of the token run. The key starts where no letter or digit precedes it, or right after an escape
// that ends in one (`%3D`, `\n`, `\x3d`, `&#61`): `task_test_...` and `xAIza...` are not keys. Every lookbehind
// reads a fixed few characters, so the rule stays linear.
const KEY_START = String.raw`(?:(?<![A-Za-z0-9])|(?<=%[0-9A-Fa-f]{2})|(?<=%u[0-9A-Fa-f]{4})|(?<=&#x[0-9A-Fa-f]{2})|(?<=&#[0-9]{2})|(?<=\\(?:[nrtbf/"\\]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[0-7]{3})))`;
const VENDOR_KEY = new RegExp(
  KEY_START + String.raw`(?:(?:sk|rk)_(?:live|test)_(?=[A-Za-z0-9]{10})|whsec_(?=[A-Za-z0-9]{16})|gl(?:pat|dt|rt|ptt|cbt|imt|ft|oas|soat|agent)-(?=[A-Za-z0-9_-]{16})|AIza(?=[A-Za-z0-9_-]{20}))[A-Za-z0-9_-]+`,
  "g",
);
// SendGrid: `SG.` then 22 and 43 characters, the two parts dot-separated.
const SENDGRID_KEY = new RegExp(KEY_START + String.raw`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}[A-Za-z0-9_-]*`, "g");

// Main's token patterns, in main's order; the vendor rules this change adds run before them.
const MAIN_SECRET_PATTERNS: readonly RegExp[] = [
  /gh[pousr]_[A-Za-z0-9]{16,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-[A-Za-z0-9]{16,}/g,
  /AKIA[0-9A-Z]{16}/g,
  // Slack bot, user, app, refresh and legacy tokens.
  /xox[abprs]-[A-Za-z0-9-]{10,}/g,
  /xapp-[A-Za-z0-9-]{10,}/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  // GitLab #1711: a PEM private-key block, through its END line or, for a truncated one, the text's end.
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
];
const SECRET_PATTERNS: readonly RegExp[] = [VENDOR_KEY, SENDGRID_KEY, ...MAIN_SECRET_PATTERNS];

// Names whose VALUE in the environment is a credential. GitLab #1848: also the pentest's engagement sessions
// (`HARVEY_APP_COOKIE_A`, `HARVEY_APP_JWT_B`, `HARVEY_JWT_ADMIN`), which none of the general words names.
const SECRET_ENV_NAME = /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|API_?KEY|SERVICE_ROLE|DB_URL|DATABASE_URL|CREDENTIAL|ACCESS_KEY|AUTH|^HARVEY_\w*(?:COOKIE|JWT))/i;

// 283-S1-3: a Cookie header holds several cookies (`sb-<ref>-auth-token.0=<URI-encoded JSON>; sb-<ref>-auth-token.1=...`),
// and a child or an app log can print one of them alone. Each `name=value` pair and each value, raw and URI-decoded,
// is held too, of 8 or more characters, as credentialSecretsFromHeaders splits a header value.
function cookieParts(value: string): string[] {
  const parts = value.split(";").flatMap((pair) => {
    const trimmed = pair.trim();
    const eq = trimmed.indexOf("=");
    return eq >= 0 ? [trimmed, trimmed.slice(eq + 1)] : [trimmed];
  });
  const decoded = parts.map((part) => {
    try {
      return decodeURIComponent(part);
    } catch {
      return part;
    }
  });
  return [...parts, ...decoded].filter((part) => part.length >= MIN_BARE_SECRET);
}

/**
 * The credential values an environment holds, for redaction by value: each secret-named variable's value of 8 or
 * more characters, for a URL-valued one its password alone too, which a message may quote without the URL, and for a
 * cookie-named one each cookie in it.
 */
export function environmentCredentialValues(environment: Readonly<Record<string, string | undefined>>): string[] {
  return Object.entries(environment).flatMap(([name, value]) => SECRET_ENV_NAME.test(name) && typeof value === "string" && value.length >= MIN_BARE_SECRET
    ? [value, ...(value.includes("://") ? credentialSecretsFromUrl(value).map(unscoped) : []), ...(/COOKIE/i.test(name) ? cookieParts(value) : [])]
    : []);
}

// GitLab #2133: a short spilled password piece is scoped to its URL's hosts for a raw Lighthouse result (GitLab #1779),
// where `?t` matched everywhere rewrote every `lib.js?t=123`. A child that holds an environment URL can name any host
// (a replica, a mirror), so an environment value's piece is hidden everywhere, as before #1779.
function unscoped(value: string): string {
  return value.startsWith(HOST_SCOPED) ? value.slice(value.indexOf("\u0000", HOST_SCOPED.length) + 1) : value;
}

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
// copied it without rewriting unrelated query strings, which can be the evidence. Read from the raw
// text and from the WHATWG parser's href, not through a URL redactor, so it stays an independent
// layer.
//
// A component of 8+ characters is matched bare, plus its encoded forms (Chrome re-encodes a
// password holding a space as %20). A shorter one is matched only in its URL context (`user:pw@`,
// `name=value`), because a 2-character value matched bare would rewrite every string that holds it.
const MIN_BARE_SECRET = 8;

// `host` (a hostKey) scopes a short component to the URLs on that host (hostScopedSecret).
function addUrlComponent(values: Set<string>, value: string, anchored: string, host?: string): void {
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
    for (const form of [anchored, anchored.replace(value, encodeURIComponent(decoded))]) values.add(host === undefined ? form : hostScopedSecret(host, form));
  }
}

// GitLab #1779: a short piece of a spilled --url password (`?t` in `http://u:/a?t@app.example`) is
// hidden everywhere main hid it EXCEPT inside an absolute address whose host is provably another
// host than the audited one: matched everywhere, `?t` rewrote every `https://cdn.example/lib.js?t=123`
// in a raw Lighthouse result. Review 297-S2-1: enumerating the forms that name the audited host
// (redirects, relative links, `//host` sources, JSON-escaped paths) missed some twice, so the rule
// is inverted and anything not provably elsewhere fails closed. The piece travels in the ordinary
// value list as one string, so every caller of redactConfiguredSecrets applies it; NUL never occurs
// in an environment value or a header, so no configured secret reads as one.
const HOST_SCOPED = "\u0000host-scoped\u0000";

function hostScopedSecret(host: string, piece: string): string {
  return `${HOST_SCOPED}${host}\u0000${piece}`;
}

// A host as compared: the WHATWG hostname (lowercase, punycode) without a trailing dot, every loopback
// name as one (`localhost`, `127.0.0.1` and `[::1]` reach the same server), and no port: the same
// hostname on another port is not provably another host. GitLab #2134: the unspecified addresses
// (`0.0.0.0`, `[::]`) reach this machine too, and an IPv4-mapped loopback (`[::ffff:127.0.0.1]`, which
// WHATWG writes `[::ffff:7f00:1]`) is 127.0.0.1.
function hostKey(hostname: string): string {
  const name = hostname.toLowerCase().replace(/\.$/, "");
  const loopback = name === "localhost" || name.endsWith(".localhost") || /^127\.\d+\.\d+\.\d+$/.test(name) || name === "[::1]";
  const local = name === "0.0.0.0" || name === "[::]" || name === "[::ffff:0:0]" || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(name);
  return loopback || local ? "localhost" : name;
}

// The hosts a short piece of a spilled password stays hidden on: the one WHATWG (and Chrome) reads
// (`u` in `http://u:/a?t@app.example`) and the one the operator typed after the last @
// (`app.example`), which a client of the same credential (a database driver's log) names instead.
// `*` stands for a typed host that does not parse: then no address is provably elsewhere.
function spillScope(parsed: URL, typed: string): string {
  const at = typed.lastIndexOf("@");
  const authority = at >= 0 ? /^[^/?#\\]*/.exec(typed.slice(at + 1))![0] : "";
  return `${hostKey(parsed.hostname)} ${(authority ? provableHostKey(authority) : undefined) ?? "*"}`;
}

// GitLab #1643: the input as the WHATWG URL parser (Node's URL, and Chrome) reads it before any
// state machine runs: leading and trailing C0 controls and spaces stripped, every tab, LF and CR
// removed. A special scheme other than file then skips any run of / and \ before its authority, so
// `http:u:/S#@h`, `http:/u:/S#@h` and `http:\\u:/S#@h` are all `http://u:/S#@h`. Every URL redactor
// starts from this form, so none of them reads a different URL than the browser navigates to.
export function whatwgNormalForm(raw: string): string {
  return typedForm(raw.replace(/[\t\n\r]/g, ""));
}

// The same, keeping every tab, LF and CR after the scheme's separator: the form a copy of the URL
// as typed has.
function typedForm(raw: string): string {
  // eslint-disable-next-line no-control-regex
  const v = raw.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "");
  const m = /^([a-z][a-z0-9+.\-\t\n\r]*):([/\\\t\n\r]*)/i.exec(v);
  if (!m) return v;
  const scheme = m[1]!.replace(/[\t\n\r]/g, "");
  const separator = /^(?:https?|wss?|ftp)$/i.test(scheme) ? "//" : m[2]!.replace(/[\t\n\r]/g, "");
  return `${scheme}:${separator}${v.slice(m[0].length)}`;
}

export function parseUrl(url: string): URL | undefined {
  try {
    return new URL(url);
  } catch {
    return undefined;
  }
}

// GitLab #1629: a password WHATWG does not read as userinfo (`http://u:\.\S@h` is host `u`, empty
// port, and the password as path) reaches Chrome's href rewritten: \ becomes /, dot segments are
// removed, a ? or # splits it into query or fragment, and ' " and space are percent-encoded. The
// typed text is not in that href, so the secret is taken from the href itself, which the parser
// derives: the text between the authority and the @ that ended the typed userinfo. Its query and
// fragment pieces are added on their own (a request URL drops the fragment), and so is each
// directory prefix of its path piece (a relative resource resolves against that directory).
// GitLab #1779: a piece too short to match bare is matched where it follows the audited origin and
// the password text before it (`//u/a?t`), and in any URL on the audited host (hostScopedSecret),
// never after its ? or # alone: `?t` alone rewrote every `lib.js?t=123` in a raw Lighthouse
// result. The origin is written with and without the href's own userinfo, which Chrome keeps in the
// URLs it reports, and the text after it is read from the href too: an empty query (`/a?#9@h`) is
// in the href but not in `search`.
function addSpilledSecret(values: Set<string>, parsed: URL, typedAtsAfter: number, scope: string): void {
  const userinfo = parsed.username || parsed.password ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ""}@` : "";
  const authority = `${parsed.protocol}//${userinfo}${parsed.host}`;
  const tails = new Set([`${parsed.pathname}${parsed.search}${parsed.hash}`]);
  if (parsed.href.startsWith(authority)) tails.add(parsed.href.slice(authority.length));
  for (const tail of tails) addSpilledRegion(values, tail, typedAtsAfter, new Set([`//${parsed.host}`, `//${userinfo}${parsed.host}`]), scope);
}

function addSpilledRegion(values: Set<string>, tail: string, typedAtsAfter: number, authorities: ReadonlySet<string>, host: string): void {
  const ats = [...tail.matchAll(/@/g)].map((a) => a.index);
  // @ is in no WHATWG percent-encode set for a path, query or fragment, so the typed @s after the
  // userinfo are still there to count; when a dot segment removed one, the last @ is the fallback.
  const at = ats[ats.length - 1 - typedAtsAfter] ?? ats[ats.length - 1];
  if (at === undefined) return;
  const lead = tail.startsWith("/") ? "/" : "";
  const region = tail.slice(lead.length, at);
  for (const authority of authorities) {
    const origin = `${authority}${lead}`;
    addUrlComponent(values, region, `${origin}${region}@`);
    const cut = region.search(/[?#]/);
    const path = cut >= 0 ? region.slice(0, cut) : region;
    addDirectoryPrefixes(values, path, origin);
    addUrlComponent(values, path, `${origin}${path}`);
    for (const piece of region.slice(path.length).matchAll(/[?#][^?#]*/g)) {
      const before = region.slice(0, path.length + piece.index);
      // Past SPILL_CONTEXT characters, the password text right before the piece is as specific as the
      // origin, and a bounded anchor keeps the values linear in the password's length.
      addUrlComponent(values, piece[0].slice(1), `${before.length > SPILL_CONTEXT ? before.slice(-SPILL_CONTEXT) : `${origin}${before}`}${piece[0]}`);
      addUrlComponent(values, piece[0].slice(1), piece[0], host);
    }
  }
}
const SPILL_CONTEXT = 2 * MIN_BARE_SECRET;

// GitLab #2131: one value per directory prefix of the path piece, each with its encoded forms, made the values
// quadratic in the path's segments (MEASURED on 793b068fb: 167 million characters for 4,000 segments). A prefix too short
// to match bare is still added on its own, anchored to the origin; there are at most four. The longer prefixes of each
// form are one prefix family per form and encoding, which matches exactly the strings those per-prefix values matched,
// in size linear in the path.
function addDirectoryPrefixes(values: Set<string>, path: string, origin: string): void {
  const ends: number[] = [];
  for (let slash = path.indexOf("/"); slash >= 0; slash = path.indexOf("/", slash + 1)) {
    if (slash + 1 >= MIN_BARE_SECRET) ends.push(slash + 1);
    else addUrlComponent(values, path.slice(0, slash + 1), `${origin}${path.slice(0, slash + 1)}`);
  }
  if (ends.length === 0) return;
  const raw = path.slice(0, ends[ends.length - 1]);
  // A prefix's decoded form, read piece by piece up to the first piece that is not valid percent-encoding (an escape never
  // spans a /). Past it, a prefix's decoded form falls back to its raw text, which the raw family holds.
  let decoded = "";
  const decodedEnds: number[] = [];
  for (const [i, end] of ends.entries()) {
    try {
      decoded += decodeURIComponent(raw.slice(ends[i - 1] ?? 0, end));
    } catch {
      break;
    }
    decodedEnds.push(decoded.length);
  }
  for (const [form, formEnds] of [[raw, ends], [decoded, decodedEnds], [raw.replaceAll("\\", "/"), ends]] as const) {
    if (formEnds.length === 0) continue;
    const pieces = formEnds.map((end, i) => form.slice(formEnds[i - 1] ?? 0, end));
    values.add(prefixFamily(form, formEnds));
    const encoded = pieces.map((piece) => encodeURIComponent(piece));
    values.add(prefixFamily(encoded.join(""), runningTotals(encoded.map((piece) => piece.length))));
    // Base64 of a prefix is the whole form's base64 up to the prefix's last complete three bytes, then the base64 of the
    // one or two bytes left, which is that member's own suffix.
    const bytes = Buffer.from(form, "utf8");
    const byteEnds = runningTotals(pieces.map((piece) => Buffer.byteLength(piece, "utf8")));
    for (const encoding of ["base64", "base64url"] as const) {
      values.add(prefixFamily(bytes.toString(encoding), byteEnds.map((end): FamilyEnd => {
        const whole = end - (end % 3);
        return end === whole ? (whole / 3) * 4 : [(whole / 3) * 4, bytes.subarray(whole, end).toString(encoding)];
      })));
    }
  }
}

function runningTotals(lengths: readonly number[]): number[] {
  let total = 0;
  return lengths.map((length) => (total += length));
}

// A prefix family stands for a set of strings that share their beginnings: at each listed end, the base text up to there,
// followed by that end's own suffix when it has one. It travels in the value list as one string, as a host-scoped piece
// does, and redactConfiguredSecrets matches every member as a configured value of its own. NUL never occurs in an
// environment value or a header, so no configured secret reads as one.
const PREFIX_FAMILY = "\u0000prefix-family\u0000";
type FamilyEnd = number | [number, string];

function prefixFamily(base: string, ends: readonly FamilyEnd[]): string {
  return `${PREFIX_FAMILY}${JSON.stringify([base, ends])}`;
}

export function credentialSecretsFromUrl(url: string): string[] {
  const values = new Set<string>();
  // Read in WHATWG's normal form, and as typed (a copy of the --url as given keeps any tab, LF or CR
  // inside it, which the normal form has deleted).
  for (const form of new Set([whatwgNormalForm(url), typedForm(url)])) addUrlSecrets(values, form);
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

// GitLab #2127: the credentials an audited route carries (Lighthouse's --route, a capacity contract's route), as exact
// values for redactConfiguredSecrets and redactSecrets. credentialSecretsFromUrl takes every query value as a credential,
// so `/orders?page=2` printed as `/orders[REDACTED]`, which a client reads as "a secret was here", and it reads no path,
// so `/reset/<token>` printed whole. Review 317-R1-1/317-S1-1 (round 1): a deny-list of credential names let
// `passcode=48213977`, `otpCode=…`, `%70assword=…` and a token in the name position (`?dXNlcjpaOXdYN3ZCM25NNQ==`) print, so
// the query reading fails closed. Review 317-R2-1/317-S2-1 (round 2): a stem list still let one-word names print
// (`clientsecret`, `smscode`, `userpin`, `csrftoken`, and `tk`, `otc`, `cvv`, which no stem names), so a pair stays readable
// only when its percent-decoded name is exactly one of PLAIN_PARAMETER_NAMES and its decoded value is empty, plain
// lowercase words, at most 10 digits, or an ISO date (`page=2`, `sort=asc`, `q=running-shoes`, `from=2024-01-01`,
// `ref=482913`). Every other pair is hidden, as typed, decoded and re-encoded, and
// its value of 8 or more characters bare. 317-R1-2: the route is read as typed and in WHATWG's normal form (a tab, LF or
// CR removed), the URL Chrome reports. In the path, a segment is hidden when the segment before it names a reset, token,
// invite or verify step and it is credential-shaped, or when the shared redactor's own rules would hide it, and a
// `user:password@` is hidden as URL userinfo is.
export function routeCredentialSecrets(route: string): string[] {
  const values = new Set<string>();
  for (const form of new Set([route, whatwgNormalForm(route)])) addRouteSecrets(values, form);
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

function addRouteSecrets(values: Set<string>, route: string): void {
  const cut = route.search(/[?#]/);
  const segments = (cut >= 0 ? route.slice(0, cut) : route).split("/");
  const steps = segments.map(credentialStep);
  for (const [index, segment] of segments.entries()) {
    const userinfo = segment.slice(0, Math.max(0, segment.lastIndexOf("@")));
    if (userinfo.includes(":")) {
      addUrlComponent(values, userinfo, `${userinfo}@`);
      const password = userinfo.slice(userinfo.indexOf(":") + 1);
      if (password.length >= MIN_BARE_SECRET) addUrlComponent(values, password, "");
    }
    // GitLab #2187: a token one or two segments after the step (Django's `/reset/<uidb64>/<token>/`).
    const afterStep = (steps[index - 1] ?? false) || (steps[index - 2] ?? false);
    if (segment && ((afterStep && credentialShaped(segment)) || patternHidden(segment))) addUrlComponent(values, segment, `/${segment}`);
  }
  for (const part of cut >= 0 ? route.slice(cut + 1).split(/[?#]/) : []) {
    for (const pair of part.split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const value = eq < 0 ? "" : pair.slice(eq + 1);
      if (eq >= 0 && plainParameterName(pair.slice(0, eq)) && plainParameterValue(value)) continue;
      for (const form of [pair, decodedQueryText(pair), encodeURI(decodedQueryText(pair))]) values.add(form);
      if (eq < 0 && pair.length >= MIN_BARE_SECRET) addUrlComponent(values, pair, pair);
      if (value.length >= MIN_BARE_SECRET) addUrlComponent(values, value, pair);
    }
  }
}
const CREDENTIAL_STEP = /(?:^|[-_.])(?:reset|forgot|recover|recovery|passwords?|tokens?|invites?|invitations?|verify|verification|confirm|confirmation|activate|activation|magic|unsubscribe|share|secrets?|keys?|sessions?)(?:$|[-_.])/i;

// GitLab #2187: a step name is also read split where its case changes (`resetPassword`, `acceptInvite`, `XMLReset`), so
// a camelCase step reads as its words do. Review 322-R1-1/322-S1-1: the split form alone cut a step word that has a case
// change inside it (`reSet`, `TOKENs`, `API_KEYs`), which main's case-insensitive test of the segment as written reads,
// so that test is kept and either reading is a step.
function credentialStep(segment: string): boolean {
  return CREDENTIAL_STEP.test(segment) || CREDENTIAL_STEP.test(segment.replace(/([a-z0-9])(?=[A-Z])|([A-Z])(?=[A-Z][a-z])/g, "$1$2-"));
}

function decodedQueryText(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

// The parameter names a route may show: paging, sorting, search, language, dates, a reference or id, and campaign tags.
const PLAIN_PARAMETER_NAMES: ReadonlySet<string> = new Set(["page", "sort", "dir", "q", "lang", "from", "to", "limit", "offset", "ref", "id", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"]);

function plainParameterName(raw: string): boolean {
  return PLAIN_PARAMETER_NAMES.has(decodedQueryText(raw));
}

function plainParameterValue(raw: string): boolean {
  const value = decodedQueryText(raw);
  return value === "" || /^[a-z]+(?:[-_.+ ][a-z]+)*$/.test(value) || /^\d{1,10}$/.test(value) || /^\d{4}-\d{2}-\d{2}$/.test(value);
}

// A path segment of 8 or more characters that is not plain lowercase words, a word of letters under 16 characters, or
// plain numbers: a random token is none of those.
function credentialShaped(raw: string): boolean {
  let value = raw;
  try {
    value = decodeURIComponent(raw);
  } catch {
    // Not valid percent-encoding: the raw form is judged.
  }
  return value.length >= MIN_BARE_SECRET && !/^[a-z]+(?:[-_.+ ][a-z]+)*$/.test(value) && !/^[A-Za-z]{1,15}$/.test(value) && !/^\d+(?:[-_.:/ ]\d+)*$/.test(value);
}

// GitLab #2495 (461-S2-1's rule): main's answer, or this tree's where it hides more.
const patternHidden = (value: string): boolean => redactSecretsWithoutQuotedValues(value) !== value || redactSecrets(value) !== value;

function addUrlSecrets(values: Set<string>, v: string): void {
  const m = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/is.exec(v);
  if (!m) {
    // An opaque path that holds a URL (`blob:http://u:p@h/`) carries that URL's credentials.
    const inner = /^[a-z][a-z0-9+.-]*:([a-z][a-z0-9+.-]*:.*)$/is.exec(v);
    if (inner) addUrlSecrets(values, whatwgNormalForm(inner[1]!));
    return;
  }
  const rest = m[2]!;
  // Userinfo as WHATWG reads it, and conservatively (everything to the last @ before the path, or
  // before ANY later @ when the text after the colon is not a port: `user:se/cret@host`).
  const userinfos = new Set<string>();
  const parsed = parseUrl(v);
  if (parsed && (parsed.username || parsed.password)) userinfos.add(parsed.password ? `${parsed.username}:${parsed.password}` : parsed.username);
  const head = rest.split("/")[0]!;
  let typedAt = -1;
  if (head.includes("@")) typedAt = head.lastIndexOf("@");
  else if (/^[^:@[]+:(?!\d+$)/.test(head) && rest.includes("@")) typedAt = rest.lastIndexOf("@");
  if (typedAt >= 0) userinfos.add(rest.slice(0, typedAt));
  // The typed userinfo runs past the authority WHATWG ended (at / ? # or, for a special scheme, \):
  // part of the password is in the href's path, query or fragment.
  const authorityEnd = rest.search(/^(?:https?|wss?|ftp|file)$/i.test(m[1]!) ? /[/?#\\]/ : /[/?#]/);
  const spilled = parsed !== undefined && authorityEnd >= 0 && typedAt > authorityEnd;
  const scope = spilled ? spillScope(parsed, v) : "";
  if (spilled) addSpilledSecret(values, parsed, rest.slice(typedAt + 1).split("@").length - 1, scope);
  for (const userinfo of userinfos) {
    addUrlComponent(values, userinfo, `${userinfo}@`);
    const colon = userinfo.indexOf(":");
    if (colon >= 0 && userinfo.length - colon - 1 >= MIN_BARE_SECRET) addUrlComponent(values, userinfo.slice(colon + 1), "");
  }
  // Query and fragment after the authority: every name=value pair, and the whole string.
  const offset = head.includes("@") ? head.lastIndexOf("@") + 1 : 0;
  const afterAuthority = rest.slice(offset);
  for (const [sep, match] of [["?", /\?([^#]*)/.exec(afterAuthority)], ["#", /#(.*)$/s.exec(afterAuthority)]] as const) {
    const part = match?.[1];
    if (!part) continue;
    // GitLab #1779: a short piece of a query or fragment wholly inside a spilled password is matched in
    // the URLs on the audited host only; matched after its ? or # anywhere (`?t`) it rewrote every
    // `lib.js?t=123` in a raw Lighthouse result. Dropping it instead left a query of `?` alone (`??`
    // in `http://localhost//&??`) visible, which addSpilledSecret, holding no empty piece, missed (297-S1-2).
    const host = spilled && offset + match!.index + match![0].length <= typedAt ? scope : undefined;
    const add = (value: string, anchored: string): void => addUrlComponent(values, value, anchored, host);
    add(part, `${sep}${part}`);
    for (const pair of part.split("&")) {
      const eq = pair.indexOf("=");
      if (eq >= 0) add(pair.slice(eq + 1), pair);
      else add(pair, `${sep}${pair}`);
    }
  }
}

// GitLab #1642: the operator's --url BASE only (a route's @ is not a credential). WHATWG reads
// some passwords as path, not userinfo: `http://u:12/S@h` is port 12 with path `/S@h`, and
// `http://:S/@h` is rejected outright, so credentialSecretsFromUrl finds no userinfo in either.
// The same reading as lighthouse-provenance's redactUrl: after WHATWG's preprocessing, an authority
// holding an @ or a colon marks everything after it up to the last @ as a spilled password, matched
// as typed and as Chrome serializes it. A rejected URL gives everything up to its last @.
const AUTHORITY_THEN_TAIL = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)(.*)$/is;

export function spilledBaseSecrets(base: string): string[] {
  const v = whatwgNormalForm(base);
  const m = AUTHORITY_THEN_TAIL.exec(v);
  if (!m || !/[@:]/.test(m[1]!)) return [];
  const values = new Set<string>();
  const parsed = parseUrl(v);
  // As WHATWG reads it and as typed, with any tab, LF or CR still inside.
  for (const form of new Set([v, typedForm(base)])) {
    const t = AUTHORITY_THEN_TAIL.exec(form);
    if (!t) continue;
    const tail = parsed ? t[2]! : `/${t[1]!}${t[2]!}`;
    const at = tail.lastIndexOf("@");
    if (at > 1) addUrlComponent(values, tail.slice(1, at), tail.slice(0, at + 1));
    // A rejected URL has no origin, so whatever names one cuts the text at its first / (`http://:S` for
    // `http://:S/@h`), and the password before that cut is matched on its own too (GitLab #1642).
    const slash = tail.indexOf("/", 1);
    if (!parsed && at > 1 && slash > 1 && slash < at) addUrlComponent(values, tail.slice(1, slash), tail.slice(0, slash));
  }
  if (parsed) addSpilledSecret(values, parsed, 0, spillScope(parsed, v));
  return [...values].filter(Boolean).sort((a, b) => b.length - a.length);
}

// Every occurrence of every secret is found in the ORIGINAL text, and each run of covered characters
// becomes one [REDACTED]. Replacing one secret at a time, longest first, let a long secret consume
// part of an overlapping shorter one (`/S#9` and `9@h/x` in `http://u:/S#9@h/x`), which then no
// longer matched and survived (GitLab #1629).
// Review 317-R2-2/317-S2-2 (round 2): one search per secret made the after-passes quadratic (a log of distinct
// `authorization: Bearer = <token>` lines, or a PGP block of distinct body runs, each adds a secret: 5 s at 100 KB where
// main took 16 ms). The unscoped secrets are now found in one pass (coverAll).
export function redactConfiguredSecrets(text: string, configuredSecrets: readonly string[]): string {
  return redactCovered(text, configuredSecrets);
}

// GitLab #2416: the local Supabase default (`postgresql://postgres:postgres@...`) makes the word `postgres` a held
// value, and hiding it wherever it occurs blanked the client's own `src/lib/postgres.ts` and `postgresClient`. A held
// value is ORDINARY, and its occurrence may stay inside a name the project holds, only when it has the shape of a word:
// lowercase letters, with a single `_` or `-` between words, 32 characters or fewer. A generated key has digits or
// capitals (a random base-62 string of that length is almost never lowercase letters alone), and every vendor
// token, URL, cookie and encoded form has a character this shape lacks, so none of them is ordinary and each is
// hidden wherever it occurs. A word-shaped password the project also spells out is the one case this still keeps.
const ORDINARY_HELD = /^[a-z]+(?:[_-][a-z]+)*$/;
const ORDINARY_HELD_MAX = 32;
export const isOrdinaryHeld = (secret: string, rule: RegExp = ORDINARY_HELD): boolean => secret.length <= ORDINARY_HELD_MAX && rule.test(secret);
// A name is a run of characters between these. `/` and `.` stay inside it, so `src/lib/postgres.ts` is one path.
// Longer names are hidden unsearched.
const NAME_BREAK = /[\s"'`()[\]{}<>,;:|=]/;
const NAME_LIMIT = 512;

/**
 * `redactConfiguredSecrets`, except that an occurrence of an ordinary held value (see ORDINARY_HELD) stays as written
 * inside a name `isOwnName` vouches for: a path that is the project's own, a name its file holds. The name is the run of
 * characters around the occurrence, without a trailing `.` or `-`. It is still hidden when a credential label
 * (`password: `, `secret=`) comes just before it, or when the name is longer than NAME_LIMIT. Every other held value is
 * hidden wherever it occurs, as before. `ordinaryRule` is a seam for the test that widens the rule (GitLab #2435).
 */
export function redactConfiguredSecretsKeepingNames(text: string, configuredSecrets: readonly string[], isOwnName: (name: string) => boolean, ordinaryRule: RegExp = ORDINARY_HELD): string {
  const ordinary: string[] = [];
  const rest: string[] = [];
  for (const secret of new Set(configuredSecrets)) (isOrdinaryHeld(secret, ordinaryRule) ? ordinary : rest).push(secret);
  const soft = ordinary.length > 0 ? coveredBy(text, ordinary) : undefined;
  if (!soft) return redactCovered(text, rest);
  const covered = coveredBy(text, rest);
  const hidden = ordinaryHidden(text, soft, isOwnName);
  if (!hidden) return hideCovered(text, covered);
  if (covered) for (let k = 0; k < hidden.length; k++) if (hidden[k]) covered[k] = 1;
  return hideCovered(text, covered ?? hidden);
}

// The marks of `soft` (the ordinary held values' occurrences) that are not inside a name the project holds. The walk
// takes one name per pass and always advances (GitLab #2435).
function ordinaryHidden(text: string, soft: Uint8Array, isOwnName: (name: string) => boolean, bareHidden?: ReadonlySet<string>): Uint8Array | undefined {
  let hidden: Uint8Array | undefined;
  for (let i = 0; i < text.length;) {
    if (!soft[i]) { i++; continue; }
    let start = i;
    while (start > 0 && !NAME_BREAK.test(text[start - 1]!)) start--;
    let end = i;
    while (end < text.length && !NAME_BREAK.test(text[end]!)) end++;
    // An occurrence that is itself a separator has no name to vouch for: it is hidden (fail closed, GitLab #2435).
    const stop = Math.max(end, i + 1);
    // The name is cut and trimmed only when it is short enough to be searched (NAME_LIMIT), so a long run of `.` or `-`
    // is never trimmed (411-R2-1).
    const searched = end > i && end - start <= NAME_LIMIT;
    const name = searched ? text.slice(start, end).replace(/[.-]+$/, "") : "";
    const kept = searched
      && unfinishedCredentialLabel(text.slice(Math.max(0, start - 64), start)) < 0
      && !bareHidden?.has(name)
      && isOwnName(name);
    if (!kept) {
      hidden ??= new Uint8Array(text.length);
      for (let k = start; k < stop; k++) if (soft[k]) hidden[k] = 1;
    }
    i = stop;
  }
  return hidden;
}

/**
 * `redactSecrets`, except that an occurrence of an ordinary held value (see ORDINARY_HELD) may stay as written inside a
 * name `isOwnName` vouches for and that is longer than the value (GitLab #2433). The name is the whole run of characters
 * between two NAME_BREAK characters around the occurrence, less a trailing `.` or `-`: an identifier or path, but
 * equally `sunshine!`, `-psunshine` or `./sunshine`, so any such token the caller vouches for keeps the word it holds
 * (GitLab #2460). A name that is exactly a held value is always hidden. What is hidden is decided on the text as given,
 * by `redactSecrets` with every held value and the pattern rules: a run of the ordinary value is put back only where it
 * is hidden by that value alone, so a credential label, a URL scheme, a longer held value or a token that holds the word
 * keep their cover (GitLab #2411).
 */
export function redactSecretsKeepingNames(text: string, configuredSecrets: readonly string[], isOwnName: (name: string) => boolean): string {
  // GitLab #2495 (461-S2-1's rule): which runs are put back is decided on main's redaction; the quoted values are hidden
  // on top of the result.
  return withExtraHidden(withoutQuotedPass(() => keepingNamesAsMain(text, configuredSecrets, isOwnName)), text, [...quotedValueRanges(text), ...wideRangesOn(text)]);
}
function keepingNamesAsMain(text: string, configuredSecrets: readonly string[], isOwnName: (name: string) => boolean): string {
  const full = redactSecrets(text, configuredSecrets);
  const ordinary = new Set(configuredSecrets.filter((secret) => isOrdinaryHeld(secret)));
  const soft = ordinary.size > 0 ? coveredBy(text, [...ordinary]) : undefined;
  if (!soft) return full;
  const hidden = ordinaryHidden(text, soft, isOwnName, ordinary);
  const keptRun = (k: number): boolean => soft[k] === 1 && !hidden?.[k];
  if (!soft.some((_mark, k) => keptRun(k))) return full;
  const hard = redactSecrets(text, configuredSecrets.filter((secret) => !ordinary.has(secret)));
  const shownFull = piecesIn(text, full);
  const shownHard = piecesIn(text, hard);
  if (!shownFull || !shownHard) return full;
  const certainlyShown = (span: PieceSpan): Uint8Array => {
    const shown = new Uint8Array(text.length);
    span.pieces.forEach((piece, i) => shown.fill(1, span.right[i]!, span.left[i]! + piece.length));
    return shown;
  };
  const visible = certainlyShown(shownFull);
  const visibleWithoutOrdinary = certainlyShown(shownHard);
  let restored = false;
  for (let i = 0, j = 0; i < text.length; i = j) {
    const here = keptRun(i);
    while (j < text.length && keptRun(j) === here) j++;
    if (!here) continue;
    let alone = true;
    for (let k = i; k < j; k++) if (!visibleWithoutOrdinary[k]) alone = false;
    if (alone) { visible.fill(1, i, j); restored = true; }
  }
  if (!restored) return full;
  const covered = new Uint8Array(text.length);
  for (let k = 0; k < text.length; k++) covered[k] = visible[k] ? 0 : 1;
  return hideCovered(text, covered);
}

// `alsoCover`, when given, marks more of `text` (the line redactor's carried values, GitLab #2252); its marks join the
// union before any run becomes [REDACTED], as one list of secrets would.
function redactCovered(text: string, configuredSecrets: readonly string[], alsoCover?: (text: string) => Uint8Array | undefined): string {
  return hideCovered(text, coveredBy(text, configuredSecrets, alsoCover));
}

function hideCovered(text: string, covered: Uint8Array | undefined): string {
  if (!covered) return text;
  let out = "";
  for (let i = 0, j = 0; i < text.length; i = j) {
    while (j < text.length && covered[j] === covered[i]) j++;
    out += covered[i] ? "[REDACTED]" : text.slice(i, j);
  }
  return out;
}

// The characters of `text` redactCovered hides, or undefined when it hides none.
function coveredBy(text: string, configuredSecrets: readonly string[], alsoCover?: (text: string) => Uint8Array | undefined): Uint8Array | undefined {
  let covered: Uint8Array | undefined;
  const scoped = new Map<string, Set<string>>();
  const plain: string[] = [];
  for (const secret of new Set(configuredSecrets)) {
    if (secret.startsWith(HOST_SCOPED)) {
      const split = secret.indexOf("\u0000", HOST_SCOPED.length);
      const host = secret.slice(HOST_SCOPED.length, split);
      if (!scoped.has(host)) scoped.set(host, new Set());
      scoped.get(host)!.add(secret.slice(split + 1));
    } else if (secret) plain.push(secret);
  }
  if (plain.length > 0) covered = coverAll(text, plain);
  if (scoped.size > 0) coverOutsideOtherHosts(text, scoped, () => (covered ??= new Uint8Array(text.length)));
  const more = alsoCover?.(text);
  if (more) {
    covered ??= new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) covered[i]! |= more[i]!;
  }
  return covered;
}

// Marks every occurrence of `secret` in `text`, in time linear in both (Knuth-Morris-Pratt). Restarting indexOf one
// past each match re-compared the whole secret at every start of an overlapping run, and filling each occurrence whole
// re-filled the run: `a` x 1M against `a` x 250k took minutes (283-S4-2). Each occurrence fills only past the end the
// previous one covered.
// `keep`, when given, decides per occurrence (its start and end) whether it is covered.
function coverOccurrences(text: string, secret: string, covered: Uint8Array, keep?: (start: number, end: number) => boolean): void {
  if (!secret) return;
  const border = new Int32Array(secret.length);
  for (let i = 1, k = 0; i < secret.length; i++) {
    while (k > 0 && secret.charCodeAt(i) !== secret.charCodeAt(k)) k = border[k - 1]!;
    if (secret.charCodeAt(i) === secret.charCodeAt(k)) k++;
    border[i] = k;
  }
  let end = 0;
  for (let i = 0, k = 0; i < text.length; i++) {
    while (k > 0 && text.charCodeAt(i) !== secret.charCodeAt(k)) k = border[k - 1]!;
    if (text.charCodeAt(i) === secret.charCodeAt(k)) k++;
    if (k < secret.length) continue;
    if (!keep || keep(i + 1 - k, i + 1)) {
      covered.fill(1, Math.max(i + 1 - k, end), i + 1);
      end = i + 1;
    }
    k = border[k - 1]!;
  }
}

// Every occurrence of every secret in one pass (Aho-Corasick), in time linear in the text plus the secrets' total
// length: at each character the longest secret ending there is found, and since matches do not start in order the union
// is taken right to left. The automaton's edges live in a Map of about 300 bytes per secret character, and V8 caps a Map
// at 2^24 entries, so past COVER_BUDGET characters of distinct secrets (about 16,000 header-log values) no automaton is
// built and the whole text is hidden: failing closed hides more, never less. A caller that redacts many strings with the
// same secrets (redactJsonStrings over a raw Lighthouse result) reuses the last automaton built.
// 2^18, written out: the environment census models no operator in a module constant.
const COVER_BUDGET = 262_144;
const FEW_SECRETS = 8;
interface CoverAutomaton {
  edges: Map<number, number>;
  fail: Int32Array;
  best: Int32Array;
  // The total length of the distinct secrets the automaton holds, every prefix-family member counted as a secret of its
  // own: the sum main took over its per-prefix values (review 322-R1-2). Infinity when the trie passed COVER_BUDGET nodes
  // and the build stopped.
  distinctTotal: number;
}
const lastAutomaton: { secrets?: readonly string[]; automaton?: CoverAutomaton } = {};
const hideAll = (text: string): Uint8Array | undefined => (text.length > 0 ? new Uint8Array(text.length).fill(1) : undefined);

// GitLab #2200: whether the whole text is hidden is main's decision, the distinct total past COVER_BUDGET, and nothing
// else. Plain secrets are distinct here (redactConfiguredSecrets removed repeats), so their lengths' sum is that total and
// is read before anything is built. A list holding a prefix family is decided by its automaton's distinct total: a weight
// read before the build (a family's base plus its members' suffixes) counted a plain path and its family's last member,
// or a base64 and a base64url member that coincide, twice, and hid the whole text below main's threshold.
// The build itself stops once its trie passes COVER_BUDGET nodes, so the Map never holds more; every node lies on a
// member (a family's base is its last member), so a trie that large means a distinct total past the budget as well.
function coverAll(text: string, secrets: readonly string[]): Uint8Array | undefined {
  const families = secrets.some((secret) => secret.startsWith(PREFIX_FAMILY));
  if (!families && secrets.reduce((sum, secret) => sum + secret.length, 0) > COVER_BUDGET) return hideAll(text);
  // A few secrets are searched one at a time (each search is linear), which spares building an automaton for every
  // string of a raw Lighthouse result and for one long configured value (283-S4-2's run against a quarter of itself).
  // A prefix family's members are found by the automaton.
  if (secrets.length <= FEW_SECRETS && !families) {
    let covered: Uint8Array | undefined;
    for (const secret of secrets) if (text.includes(secret)) coverOccurrences(text, secret, (covered ??= new Uint8Array(text.length)));
    return covered;
  }
  // Compared element by element: a joined key is ambiguous once a secret holds the separator (317-R3-1).
  const last = lastAutomaton.secrets;
  if (lastAutomaton.automaton === undefined || last === undefined || last.length !== secrets.length || secrets.some((secret, i) => secret !== last[i])) {
    lastAutomaton.automaton = buildCoverAutomaton(secrets);
    lastAutomaton.secrets = [...secrets];
  }
  // Review 322-R1-2: main held each directory prefix as a value of its own, so past about 135 segments its total passed
  // the budget and the whole text was hidden. The families hold the same members in linear space, and their distinct
  // total decides exactly as main's sum did. A list past the budget keeps its stopped build, so the next string of a raw
  // Lighthouse result is hidden without building again.
  if (lastAutomaton.automaton.distinctTotal > COVER_BUDGET) return hideAll(text);
  return automatonCover(lastAutomaton.automaton, text);
}

function automatonCover({ edges, fail, best }: CoverAutomaton, text: string): Uint8Array | undefined {
  const longest = new Int32Array(text.length);
  let any = false;
  for (let i = 0, state = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    while (state !== 0 && !edges.has(state * 0x10000 + c)) state = fail[state]!;
    state = edges.get(state * 0x10000 + c) ?? 0;
    longest[i] = best[state]!;
    if (longest[i]! > 0) any = true;
  }
  if (!any) return undefined;
  const covered = new Uint8Array(text.length);
  for (let i = text.length - 1, from = Infinity; i >= 0; i--) {
    if (longest[i]! > 0) from = Math.min(from, i + 1 - longest[i]!);
    if (from <= i) covered[i] = 1;
  }
  return covered;
}

function buildCoverAutomaton(secrets: readonly string[]): CoverAutomaton {
  const edges = new Map<number, number>();
  const parent = [0];
  const code = [0];
  const depth = [0];
  const longestAt = [0];
  const overBudget: CoverAutomaton = { edges: new Map(), fail: new Int32Array(1), best: new Int32Array(1), distinctTotal: Infinity };
  // The nodes `text` passes through from `node`, which is at depth `from`; the last node is the last entry. Undefined once
  // the trie would pass COVER_BUDGET nodes besides the root.
  const insert = (node: number, from: number, text: string): number[] | undefined => {
    const path = [node];
    for (let i = 0; i < text.length; i++) {
      const edge = node * 0x10000 + text.charCodeAt(i);
      let next = edges.get(edge);
      if (next === undefined) {
        if (depth.length > COVER_BUDGET) return undefined;
        next = depth.length;
        parent.push(node);
        code.push(text.charCodeAt(i));
        depth.push(from + i + 1);
        longestAt.push(0);
        edges.set(edge, next);
      }
      node = next;
      path.push(node);
    }
    return path;
  };
  for (const secret of secrets) {
    if (!secret.startsWith(PREFIX_FAMILY)) {
      const path = insert(0, 0, secret);
      if (path === undefined) return overBudget;
      longestAt[path.at(-1)!] = secret.length;
      continue;
    }
    // Every member of a prefix family is a secret of its own: the base's node at each end, or that node's suffix.
    const [base, ends] = JSON.parse(secret.slice(PREFIX_FAMILY.length)) as [string, FamilyEnd[]];
    const along = insert(0, 0, base);
    if (along === undefined) return overBudget;
    for (const end of ends) {
      const [at, suffix] = typeof end === "number" ? [end, ""] : end;
      const path = insert(along[at]!, at, suffix);
      if (path === undefined) return overBudget;
      const member = path.at(-1)!;
      longestAt[member] = Math.max(longestAt[member]!, at + suffix.length);
    }
  }
  // Before the failure links, longestAt is non-zero only where an inserted string ends, and there it is that string's
  // length, so the sum is the total length of the distinct strings (redactConfiguredSecrets has already removed repeats).
  let distinctTotal = 0;
  for (const at of longestAt) distinctTotal += at;
  // Nodes are numbered as they are created, so a parent always precedes its child; breadth-first order by depth gives
  // every node its parent's failure link first.
  const order = Array.from(depth.keys()).sort((a, b) => depth[a]! - depth[b]!);
  const fail = new Int32Array(depth.length);
  const best = Int32Array.from(longestAt);
  for (const node of order) {
    if (depth[node]! <= 1) continue;
    let f = fail[parent[node]!]!;
    while (f !== 0 && !edges.has(f * 0x10000 + code[node]!)) f = fail[f]!;
    fail[node] = edges.get(f * 0x10000 + code[node]!) ?? 0;
    if (best[node] === 0) best[node] = best[fail[node]!]!;
  }
  return { edges, fail, best, distinctTotal };
}

// A URL ends where a URL Chrome reports never holds a character raw: whitespace, " < > and `. An
// apostrophe does not end one (WHATWG leaves ' raw in a path: `http://u/'2?X`).
const URL_AUTHORITY_END = /[/\\?#\s"'<>`]/;
const USERINFO_END = /[/\\?#\s"<>`]/;
const URL_END = /[\s"<>`]/;

// What may stand right before a protocol-relative `//host`: never a path or word character.
const PROTOCOL_RELATIVE_AFTER = /[\s"'=([{|,;<>`]/;

// The hostKey an absolute address's authority provably names, or undefined when it does not parse as
// a host (the address then counts as possibly the audited one). The hostname goes through WHATWG's
// parser, so a raw Unicode host and its punycode, upper and lower case, and percent-escapes compare equal.
function provableHostKey(authority: string): string | undefined {
  const host = authority.slice(authority.lastIndexOf("@") + 1);
  const colon = host.startsWith("[") ? host.indexOf("]:") + 1 : host.lastIndexOf(":");
  const name = colon > 0 ? host.slice(0, colon) : host;
  if (!name || (colon > 0 && !/^\d*$/.test(host.slice(colon + 1)))) return undefined;
  const parsed = parseUrl(`http://${name}`);
  return parsed && parsed.port === "" && parsed.pathname === "/" && parsed.username === "" ? hostKey(parsed.hostname) : undefined;
}

interface AbsoluteAddress {
  start: number;
  authorityEnd: number;
  end: number;
  // Every reading of the host; the address is provably elsewhere only when each one provably names another host.
  hosts: (string | undefined)[];
  nested: boolean;
}

// The absolute addresses of `text`, in order: `<scheme>://` or a protocol-relative `//` (JSON's `\/\/`
// too), with the hostKey each provably names. One address runs to URL_END or to the next address, so
// an address nested in another's query (`https://cdn/x?next=http://u/a?t`) is judged on its own, and
// `nested` marks one that starts inside an earlier address. Each character is read a bounded number
// of times: authorities do not overlap, and the URL end is found once per run of nested addresses.
function absoluteAddresses(text: string): AbsoluteAddress[] {
  const found: AbsoluteAddress[] = [];
  let urlEnd = -1;
  for (let i = text.indexOf("/"); i >= 0; i = text.indexOf("/", i + 1)) {
    let separator: number;
    let authorityStart: number;
    if (text[i + 1] === "/") [separator, authorityStart] = [i, i + 2];
    else if (text[i - 1] === "\\" && text[i + 1] === "\\" && text[i + 2] === "/") [separator, authorityStart] = [i - 1, i + 3];
    else continue;
    let start = separator;
    if (text[separator - 1] === ":") {
      let schemeStart = separator - 1;
      while (schemeStart > 0 && separator - schemeStart < 33 && /[a-z0-9+.-]/i.test(text[schemeStart - 1]!)) schemeStart--;
      start = schemeStart;
      if (!/^[a-z]/i.test(text.slice(schemeStart, separator - 1))) {
        i = authorityStart - 1;
        continue;
      }
    } else if (separator > 0 && !PROTOCOL_RELATIVE_AFTER.test(text[separator - 1]!)) {
      i = authorityStart - 1;
      continue;
    }
    let authorityEnd = authorityStart;
    while (authorityEnd < text.length && !URL_AUTHORITY_END.test(text[authorityEnd]!)) authorityEnd++;
    // GitLab #2134: WHATWG reads `http://x'@localhost/` as user `x'` on localhost, so when an @ follows an apostrophe in
    // the authority, the host after the @ is read too. Review 317-S1-4 (round 1): the reading that stops at the
    // apostrophe is kept beside it (`http://localhost'@cdn.example/` names localhost to it), so the address is off the
    // audited host only when both readings say so. The run read here stops at the next / or \, where any later address
    // must start, so no character is read twice.
    const hostReadings = [provableHostKey(text.slice(authorityStart, authorityEnd))];
    if (text[authorityEnd] === "'") {
      let userinfoEnd = authorityEnd;
      while (userinfoEnd < text.length && !USERINFO_END.test(text[userinfoEnd]!)) userinfoEnd++;
      if (text.slice(authorityEnd, userinfoEnd).includes("@")) {
        authorityEnd = userinfoEnd;
        hostReadings.push(provableHostKey(text.slice(authorityStart, authorityEnd)));
      }
    }
    const nested = start < urlEnd;
    if (!nested) {
      urlEnd = authorityEnd;
      while (urlEnd < text.length && !URL_END.test(text[urlEnd]!)) urlEnd++;
    }
    const previous = found[found.length - 1];
    if (previous && previous.end > start) previous.end = start;
    found.push({ start, authorityEnd, end: urlEnd, hosts: hostReadings, nested });
    i = Math.max(i, authorityEnd - 1);
  }
  // GitLab #2134: a same-site address nested in another site's link escapes the reading above when it is written
  // without `//` (`next=http:\\localhost\a?…`, `next=http:/localhost/a?…`) or as a rooted path (`next=/b?…`), so an
  // address whose own text after its authority holds a scheme followed by / or \, or a / or \ right after = ? & or #,
  // is not provably on another host. Each address's own text is read once (addresses do not overlap).
  for (const address of found) {
    if (NESTED_REFERENCE.test(text.slice(address.authorityEnd, address.end))) address.hosts = [undefined];
  }
  return found;
}
const NESTED_REFERENCE = /(?<![A-Za-z0-9+.-])[0-9+.-]*[A-Za-z][A-Za-z0-9+.-]*:[/\\]|[=?&#][/\\]/;

// Covers every occurrence of each host-scoped piece, except one that lies wholly inside absolute
// addresses whose host is provably none of its scope's hosts (spillScope; `*` in a scope exempts
// nothing). An address nested in another counts only if every address it is nested in is provably
// elsewhere too.
function coverOutsideOtherHosts(text: string, scoped: ReadonlyMap<string, ReadonlySet<string>>, covered: () => Uint8Array): void {
  const occurring = [...scoped].map(([scope, pieces]) => [new Set(scope.split(" ")), [...pieces].filter((piece) => piece && text.includes(piece))] as const).filter(([, pieces]) => pieces.length > 0);
  if (occurring.length === 0) return;
  const addresses = absoluteAddresses(text);
  for (const [hosts, pieces] of occurring) {
    const exempt = new Uint8Array(text.length);
    let chainElsewhere = false;
    for (const address of addresses) {
      chainElsewhere = !hosts.has("*") && address.hosts.every((host) => host !== undefined && !hosts.has(host)) && (!address.nested || chainElsewhere);
      if (chainElsewhere) exempt.fill(1, address.start, address.end);
    }
    // exemptBefore[i]: how many of the first i characters lie in an address provably off the scope.
    const exemptBefore = new Int32Array(text.length + 1);
    for (let i = 0; i < text.length; i++) exemptBefore[i + 1] = exemptBefore[i]! + exempt[i]!;
    for (const piece of pieces) coverOccurrences(text, piece, covered(), (start, end) => exemptBefore[end]! - exemptBefore[start]! < end - start);
  }
}

/**
 * A 32+ character hex run written as a value (right after `=`, `:` or a quote). A git sha in a plain
 * sentence has none of those before it and survives; a run written as a value is far likelier a key or
 * digest-shaped token. For the CLI boundary, where nothing may leak; redactSecrets does not apply it.
 */
export function redactAdjacentHexTokens(text: string): string {
  return text.replace(/([=:"']\s*)[0-9a-fA-F]{32,}\b/g, "$1[REDACTED]");
}

// Userinfo of ANY scheme (postgres://, redis://, amqp://, ...): a connection string is a credential. The match
// runs to the LAST @ before the path, so a password that itself holds an @ is covered whole. GitLab #1853: a scheme
// starts only where no scheme character precedes its run (any digits and + . - first), so a long run is scanned
// once; reading it again from every later letter was quadratic (MEASURED on main f89ca6ef1: 3.5 s for 80,000
// letters).
const URL_USERINFO = /((?<![a-z0-9+.-])[0-9+.-]*[a-z][a-z0-9+.-]*:\/\/)([^\s/]+)@/gi;
// A user part worth keeping readable: a word (`git`, `registry`, `deploy`), not a token used as the user.
const WORD_USER = /^[A-Za-z][A-Za-z._-]{0,31}$/;

// A host WHATWG accepts in an authority: a name of letters, digits, dots and dashes, or a bracketed IPv6 literal, with
// an optional port of up to five digits.
const WHATWG_HOST = /^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d{0,5})?$/;

// GitLab #1853, 283-S1-1: what of `scheme://<region>@` stays readable. Two things only, each decided by a predicate: a
// userinfo with no password that is one word (`git@`, `registry@`); and, when the region's first ? or # comes before
// its last @, the host in front of that ? or # (a query's `?ref=user@example.com` is not userinfo), provided WHATWG
// accepts it as a host and any user part in front of it is one word, with the query up to the @ still hidden.
// Everything else is hidden whole, as on main: any userinfo with a password (one holding an @ and a later ? or #
// included, so no fragment of it prints), an @ in the user part followed by `:secret` (`alerts@corp.com:pw#@smtp`), a
// "host" that is not a host, and a scheme right after / : @ or \, which may sit inside another URL's userinfo
// (`http://u://S@h` is user `u` with the password `//S`).
function redactUserinfo(scheme: string, region: string, before: string): string {
  const hidden = `${scheme}[REDACTED]@`;
  if (/[/:@\\]/.test(before)) return hidden;
  const special = region.search(/[?#@:]/);
  if (special >= 0 && region[special] === ":" && !/^\d{1,5}[?#]/.test(region.slice(special + 1))) return hidden;
  const query = region.search(/[?#]/);
  if (query < 0) return WORD_USER.test(region) ? `${scheme}${region}@` : hidden;
  const at = query === 0 ? -1 : region.lastIndexOf("@", query - 1);
  if (!WHATWG_HOST.test(region.slice(at + 1, query)) || (at >= 0 && !WORD_USER.test(region.slice(0, at)))) return hidden;
  return `${scheme}${region.slice(0, query)}${region[query]}${region.slice(query + 1) ? "[REDACTED]" : ""}@`;
}

// The query and fragment of an http(s) URL: within one run of non-space text, from the first http(s):// that is
// followed by at least one character and then a ? or #, the rest of the run. GitLab #1853: the regex form
// (`(https?:\/\/[^\s?#]+)[?#][^\s]*`) read a run again from every later http:// in it, quadratic on
// `http://http://...`; this reads each run once and returns what that regex returned.
function redactHttpQueries(text: string): string {
  return text.replace(/\S+/g, (run) => {
    const separator = /[?#]/g;
    let next = -1;
    for (const scheme of run.matchAll(/https?:\/\//gi)) {
      const from = scheme.index + scheme[0].length;
      // The first ? or # at or after `from`; each search starts past the last one found, so the run is read once.
      if (next < from) {
        separator.lastIndex = from;
        next = separator.exec(run)?.index ?? Infinity;
      }
      if (next === Infinity) return run;
      if (next > from) return `${run.slice(0, next)}?[REDACTED]`;
    }
    return run;
  });
}

// The rules before the credential words: URL userinfo (`userinfo` decides what of it stays), an Authorization header's
// Basic or Bearer credential, the http query, then the token patterns.
function rewriteBeforeCredentialWords(text: string, userinfo: (scheme: string, region: string, before: string) => string, patterns: readonly RegExp[]): string {
  let out = redactHttpQueries(text
    .replace(URL_USERINFO, (_match, scheme: string, region: string, offset: number, whole: string) => userinfo(scheme, region, whole[offset - 1] ?? ""))
    .replace(/(authorization["'\s:=]+(?:basic|bearer)\s+)[^\s"',;]+/gi, "$1[REDACTED]"));
  for (const pattern of patterns) out = out.replace(pattern, "[REDACTED]");
  return out;
}

// GitLab #3038: characters that read as nothing between a credential name and its operator (format characters such as U+200B,
// U+00AD and U+2060, combining marks, and the other default-ignorable code points). A rule that reads the name and the
// operator side by side misses the assignment when one sits between them. Control characters other than whitespace count
// too for a caller that only refuses (`controls`); redactSecrets leaves them, because its callers join text with one (the
// boundary line's field join is U+0001) and a join taken out would change what is hidden.
const INVISIBLE = /[\p{Cf}\p{M}\p{Default_Ignorable_Code_Point}]/u;
const INVISIBLE_OR_CONTROL = /(?![\t\n\v\f\r])[\p{Cc}\p{Cf}\p{M}\p{Default_Ignorable_Code_Point}]/u;

// `text` with those characters taken out, and for each character of that text its offset in `text`; undefined when there is
// none to take out. Offsets are UTF-16 units, so a range of the stripped text maps to one of `text` through `kept`.
export interface InvisibleFree { text: string; kept: Int32Array; length: number }
export function withoutInvisible(text: string, controls = false): InvisibleFree | undefined {
  const re = controls ? INVISIBLE_OR_CONTROL : INVISIBLE;
  if (!re.test(text)) return undefined;
  const kept = new Int32Array(text.length);
  const pieces: string[] = [];
  let n = 0;
  let at = 0;
  for (const ch of text) {
    if (!re.test(ch)) {
      pieces.push(ch);
      for (let k = 0; k < ch.length; k++) kept[n++] = at + k;
    }
    at += ch.length;
  }
  return { text: pieces.join(""), kept: kept.subarray(0, n), length: text.length };
}

// Each held value as written and with its own invisible characters taken out, so a held value that holds one still matches in
// the stripped reading.
export function withStrippedHeld(secrets: readonly string[], controls = false): string[] {
  return secrets.flatMap((secret) => {
    const plain = withoutInvisible(secret, controls)?.text;
    return plain === undefined || plain === "" ? [secret] : [secret, plain];
  });
}

// Where each run redactSecrets replaced lies in `text`. The leftmost and rightmost readings must agree; otherwise the
// replaced text is not known and the caller refuses.
export function replacedSpans(text: string, redacted: string): { from: number; to: number }[] | undefined {
  if (redacted === text) return [];
  const pieces = redacted.split("[REDACTED]");
  const first = pieces[0]!;
  const last = pieces.at(-1)!;
  if (!text.startsWith(first) || !text.endsWith(last) || text.length - last.length <= first.length) return undefined;
  const left: { from: number; to: number }[] = [];
  let pos = first.length;
  for (let i = 1; i < pieces.length; i++) {
    const at = i === pieces.length - 1 ? text.length - last.length : text.indexOf(pieces[i]!, pos + 1);
    if (at <= pos) return undefined;
    left.push({ from: pos, to: at });
    pos = at + pieces[i]!.length;
  }
  const right: { from: number; to: number }[] = [];
  pos = text.length - last.length;
  for (let i = pieces.length - 2; i >= 1; i--) {
    const at = text.lastIndexOf(pieces[i]!, pos - 1 - pieces[i]!.length);
    if (at < first.length + 1 || at + pieces[i]!.length >= pos) return undefined;
    right.unshift({ from: at + pieces[i]!.length, to: pos });
    pos = at;
  }
  right.unshift({ from: first.length, to: pos });
  return JSON.stringify(left) === JSON.stringify(right) ? left : undefined;
}

// The ranges of `text` that `redacted` (a redaction of `view.text`) may hide, as ranges of `text`. Where a hidden run could lie
// in more than one place (two markers side by side, a separator that also occurs inside a hidden block), every character that
// any placement could cover is a range; undefined where the shown pieces have no placement at all. A range runs to
// the next character the stripped text keeps, so the invisible characters and marks after a hidden value go with it.
function rangesOfStripped(view: InvisibleFree, redacted: string): [number, number][] | undefined {
  const span = piecesIn(view.text, redacted);
  if (!span) return undefined;
  const shown = new Uint8Array(view.text.length);
  span.pieces.forEach((piece, i) => {
    if (span.right[i]! < span.left[i]! + piece.length) shown.fill(1, span.right[i]!, span.left[i]! + piece.length);
  });
  const ranges: [number, number][] = [];
  for (let at = 0; at < shown.length;) {
    if (shown[at]) { at++; continue; }
    let end = at;
    while (end < shown.length && !shown[end]) end++;
    ranges.push([view.kept[at]!, end < shown.length ? view.kept[end]! : view.length]);
    at = end;
  }
  return ranges;
}

// GitLab #3038: the text is read as written, and again with those characters taken out; what the second reading hides is
// hidden on top of the first, on the text as written. The output is always the text as written with runs hidden, never the
// stripped text, so a value main hid is hidden here, a visible mark is never removed, and a text whose second reading adds
// nothing prints as main prints it. Where the second reading's hidden runs have more than one possible place, every place they
// could be is hidden. Where they have none, the text is withheld whole and the output says so (UNPLACED_WITHHELD), which a
// bare marker would not: it reads as "a secret was here".
const UNPLACED_WITHHELD = "[REDACTED: text withheld because its credential-bearing runs could not be placed in it]";
//
// GitLab #3849: `sql` is for a caller that knows the text is SQL. Only then do isSqlReference and beforeClosers show what
// main's rules hid; any other text (a log line, a properties file) has no column to show, so there they show nothing.
export function redactSecrets(text: string, configuredSecrets: readonly string[] = [], options: { sql?: boolean } = {}): string {
  const was = sqlText.read;
  sqlText.read = options.sql === true;
  try {
    return redactReadings(text, configuredSecrets);
  } finally {
    sqlText.read = was;
  }
}
const sqlText = { read: false };
function redactReadings(text: string, configuredSecrets: readonly string[]): string {
  const direct = redactAsWritten(text, configuredSecrets);
  const view = withoutInvisible(text);
  if (!view) return direct;
  const seen = rangesOfStripped(view, redactAsWritten(view.text, withStrippedHeld(configuredSecrets)));
  return seen ? withExtraHidden(direct, text, seen) : UNPLACED_WITHHELD;
}

function redactAsWritten(text: string, configuredSecrets: readonly string[]): string {
  return withWideHidden(redactCarrying(text, configuredSecrets, []), text);
}

/**
 * redactSecrets without GitLab #2495's quoted-value pass (quotedValueRanges): the rules as they stood before it. For a
 * caller that chooses between renderings by whether redaction changed a text (gitRefusalSummary withholds a line whose
 * readings disagree; the audit context takes its plain redactor when a value only it holds shows), so it chooses at least
 * as it did before that pass: a quoted value hidden by the pass can make two readings agree that before it disagreed, and
 * the line then printed text the withheld line hid (the !433 reviewers' fuzz corpus, 494 of 73,584 lines).
 */
export function redactSecretsWithoutQuotedValues(text: string, configuredSecrets: readonly string[] = []): string {
  return withoutQuotedPass(() => redactSecrets(text, configuredSecrets));
}

/**
 * GitLab #2495 (461-S2-1's rule): for a caller that builds its output from redactSecretsWithoutQuotedValues (main's
 * redaction, every split and check made on it), `rendered` (a redaction of `text`) with the quoted values `text` holds
 * hidden on top. `context` is the text the quoted values are read in, of which `text` starts at `at` (a value can open
 * before `text` starts).
 */
export function hideQuotedValues(rendered: string, text: string, context = text, at = 0): string {
  return hideQuotedAnd(quotedPass.read ? cookieRangesOf(context, at, at + text.length) : [], rendered, text, context, at);
}
// `cookies` are ranges of `context`.
function hideQuotedAnd(cookies: readonly [number, number][], rendered: string, text: string, context = text, at = 0): string {
  // GitLab #2744: the assignment-like shapes never cross a line, so they are read on the lines `text` covers, not on the
  // whole context again for each line a caller asks about (a source excerpt asks once per line of a file).
  const first = at > 0 ? context.lastIndexOf("\n", at - 1) + 1 : 0;
  const after = context.indexOf("\n", at + text.length);
  const last = after < 0 ? context.length : after;
  const assigned = quotedPass.read ? assignedValueRanges(context.slice(first, last)).map(([from, to]): [number, number] => [from + first, to + first]) : [];
  // GitLab #2756: a heredoc body or a value on the next line lies on other lines than its name, so these are read on the whole
  // context, once per context a caller asks about line by line.
  const wide = quotedPass.read ? wideRangesOf(context, at, at + text.length) : [];
  // GitLab #2861: the quoted values are read once per context too, and only those that reach this line are carried to it.
  const quoted = readQuotedFor(context, at, at + text.length);
  return withExtraHidden(rendered, text, [...quoted, ...assigned, ...wide, ...cookies].map(([from, to]) => [from - at, to - at]));
}
// The context's ranges, joined where they meet and in order, read once per context; for each line a caller asks about,
// only those that reach it (a heredoc body is a range per line).
interface RangesRead { context?: string; ranges?: [number, number][] }
const wideRangesRead: RangesRead = {};
const quotedRangesRead: RangesRead = {};
const cookieRangesRead: RangesRead = {};
function reachingRanges(cache: RangesRead, context: string, read: (context: string) => [number, number][], from: number, to: number): [number, number][] {
  if (cache.context !== context || cache.ranges === undefined) {
    const joined: [number, number][] = [];
    for (const [a, b] of read(context).sort((x, y) => x[0] - y[0])) {
      const last = joined.at(-1);
      if (last !== undefined && a <= last[1]) last[1] = Math.max(last[1], b);
      else joined.push([a, b]);
    }
    cache.ranges = joined;
    cache.context = context;
  }
  const ranges = cache.ranges;
  let low = 0;
  let high = ranges.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (ranges[mid]![1] > from) high = mid;
    else low = mid + 1;
  }
  const reaching: [number, number][] = [];
  for (let i = low; i < ranges.length && ranges[i]![0] < to; i++) reaching.push(ranges[i]!);
  return reaching;
}
const wideRangesOf = (context: string, from: number, to: number): [number, number][] => reachingRanges(wideRangesRead, context, wideValueRanges, from, to);
const cookieRangesOf = (context: string, from: number, to: number): [number, number][] => reachingRanges(cookieRangesRead, context, (whole) => cookieHeaderRanges(whole).ranges, from, to);
const readQuotedFor = (context: string, from: number, to: number): [number, number][] => reachingRanges(quotedRangesRead, context, readQuotedOnly, from, to);

/**
 * GitLab #2495 (461-S2-1's rule): `shape` (a length cut, an excerpt) applied to main's redaction of `text`, so where the
 * text is cut is decided as main decides it, and the quoted values the result holds hidden on top of it. For a caller
 * that cuts redacted text: a cut made on this tree's redaction, shorter or longer than main's, let in text main's cut left
 * out. The cookie values are those of `text` itself (hideQuotedValuesThrough).
 */
export function redactSecretsThen(text: string, configuredSecrets: readonly string[], shape: (redacted: string) => string): string {
  return hideQuotedValuesThrough(text, redactSecretsWithoutQuotedValues(text, configuredSecrets), shape);
}

/**
 * GitLab #2554: `shape` applied to `rendered` (main's redaction of `text`), then `again` (a second redaction of the result,
 * where a caller has one), with the quoted values that holds and the cookie values of `text` hidden on top. A cookie header
 * is read in `text`, before the cut: a cut can drop the header's name, join the lines that end it (childOutputExcerpt) or,
 * with a redaction before it, lose the quote that closes it. `shape` runs a second time with each cookie value's characters
 * replaced one for one, and where they come out is what is hidden. The blanks between its words stay blanks: as one long word
 * the value would cost a pattern that reads unbroken runs far more than its words do (332-S2-2). A shape that treats the two
 * differently (it rewrote a path inside a value) has its result read for headers as a child's joined output instead.
 */
export function hideQuotedValuesThrough(text: string, rendered: string, shape: (redacted: string) => string, again = (shaped: string): string => shaped): string {
  const shaped = shape(rendered);
  const shown = again(shaped);
  const cookies = quotedPass.read ? cookiesCarried(text, rendered, shaped, shape) : [];
  return cookies === undefined ? hideQuotedValuesJoined(shown) : withExtraHidden(hideQuotedAnd([], shown, shown), shaped, cookies);
}
function cookiesCarried(text: string, rendered: string, shaped: string, shape: (redacted: string) => string): [number, number][] | undefined {
  const { ranges } = cookieHeaderRanges(text);
  const view = withoutInvisible(text);
  if (view) for (const [from, to] of cookieHeaderRanges(view.text).ranges) ranges.push([view.kept[from]!, to < view.text.length ? view.kept[to]! : text.length]);
  return carriedThrough(text, rendered, ranges, shaped, shape);
}
/** Where `ranges` of `text` come out in `shaped`, which is `shape(rendered)`; undefined when no reading of the text places them. */
function carriedThrough(text: string, rendered: string, ranges: [number, number][], shaped: string, shape: (redacted: string) => string): [number, number][] | undefined {
  if (ranges.length === 0) return ranges;
  const span = piecesIn(text, rendered);
  const stand = ["\uE000", "\uE001", "\uE002"].find((char) => !rendered.includes(char));
  if (!span || stand === undefined) return undefined;
  const hidden = new Int32Array(text.length + 1);
  for (const [from, to] of ranges) {
    hidden[from]!++;
    hidden[to]!--;
  }
  for (let i = 0, open = 0, count = 0; i <= text.length; i++) {
    open += hidden[i]!;
    hidden[i] = count;
    if (open > 0) count++;
  }
  // A piece that can lie in more than one place is hidden where any of them is.
  const masked = span.pieces.map((piece, i) => {
    const hides = (k: number): boolean => piece[k] !== "\n" && hidden[span.right[i]! + k + 1]! > hidden[span.left[i]! + k]!;
    let out = "";
    for (let k = 0; k < piece.length;) {
      const from = k;
      const hide = hides(k);
      while (k < piece.length && hides(k) === hide) k++;
      const run = piece.slice(from, k);
      // Blanks at the run's ends (beside a marker) are replaced too, so they come out as hidden.
      out += hide ? run.replace(/\S+|\s+/g, (part, at: number) => (at > 0 && at + part.length < run.length && /\s/.test(part[0]!) ? part : stand.repeat(part.length))) : run;
    }
    return out;
  }).join(MARKER);
  if (masked === rendered) return [];
  const out = shape(masked);
  if (out.length !== shaped.length) return undefined;
  const carried: [number, number][] = [];
  // Blanks between two hidden words are the value's own: two values always have a `;`, a name or a line between them.
  for (let i = 0, after = -1; i < out.length; i++) {
    if (out[i] === stand) {
      carried.push([after < 0 ? i : after, i + 1]);
      after = i + 1;
    } else if (out[i] !== shaped[i]) return undefined;
    else if (/\S|\n/.test(out[i]!)) after = -1;
  }
  return carried;
}

/** hideQuotedValues for a child's output already joined into one line (childOutputExcerpt): a header ends where its line did. */
export function hideQuotedValuesJoined(shown: string): string {
  return hideQuotedAnd(quotedPass.read ? cookieHeaderRanges(shown.replaceAll(" | ", "  \n")).ranges : [], shown, shown);
}

// `run` with quotedValueRanges off, the switch put back to the value it had.
export const withMainRedaction = <T>(run: () => T): T => withoutQuotedPass(run);
function withoutQuotedPass<T>(run: () => T): T {
  const was = quotedPass.read;
  quotedPass.read = false;
  try {
    return run();
  } finally {
    quotedPass.read = was;
  }
}

// Whether wideValueRanges reads dotted keys (dottedPasswdRanges).
const dottedPass = { read: true };
/**
 * GitLab #2100: for a caller that decides what else to hide from this module's output (the install-script and lockfile-source
 * rows). `build` runs with the dotted-key reader off, so every check in it reads what it read before that reader, and the
 * values of dotted keys are hidden in the text it returns. The result therefore never shows what the caller hid without the
 * reader. A call inside another one leaves the reader to the outer call.
 */
export function hideDottedPasswdAfter(build: () => string): string {
  if (!dottedPass.read || !quotedPass.read) return build();
  dottedPass.read = false;
  let shown: string;
  try {
    shown = build();
  } finally {
    dottedPass.read = true;
  }
  const direct = withExtraHidden(shown, shown, dottedPasswdRanges(shown), true);
  const view = withoutInvisible(shown);
  if (!view) return direct;
  const seen = rangesOfStripped(view, withExtraHidden(view.text, view.text, dottedPasswdRanges(view.text), true));
  return seen ? withExtraHidden(direct, shown, seen) : UNPLACED_WITHHELD;
}

// A reader redacts an excerpt inside the sentence that quotes it, where an open quote at its end runs on over the next words.
function inSentence(text: string, redact: (text: string) => string): string {
  const alone = redact(text);
  if (alone.endsWith(MARKER)) return alone;
  const read = redact(`${text} and so on`);
  return read.endsWith(MARKER) ? read : alone;
}

/**
 * hideDottedPasswdAfter for a caller that cuts its text or hands it to a reader that redacts it again. `shape` (the cut, or the
 * lines it picks) is applied to what `build` returns: it can drop a dotted key and keep its value, so the values are read before
 * it and hidden where they come out. `build` writes the folders, so `shape` rewrites none. `again` is the later reader's
 * redaction: it runs here too, before anything is hidden, because it reads labels and quotes a hidden value takes with it.
 * Text with no value of a dotted key is returned as `shape` leaves it.
 */
export function hideDottedPasswdThrough(build: () => string, shape: (text: string) => string, again = (shaped: string): string => shaped): string {
  if (!dottedPass.read || !quotedPass.read) return shape(build());
  const ranges: [number, number][] = [];
  let carried: [number, number][] | undefined;
  let shaped = "";
  const once = hideDottedPasswdAfter(() => {
    const whole = build();
    shaped = shape(whole);
    ranges.push(...dottedPasswdRanges(whole));
    const view = withoutInvisible(whole);
    if (view) for (const [from, to] of dottedPasswdRanges(view.text)) ranges.push([view.kept[from]!, to < view.text.length ? view.kept[to]! : whole.length]);
    carried = carriedThrough(whole, whole, ranges, shaped, shape);
    return shaped;
  });
  if (ranges.length === 0 && once === shaped) return shaped;
  const shown = hideDottedPasswdAfter(() => inSentence(shaped, again));
  // The values `shape` left whole are read before `again`, which can hide the part of one that says where it ends.
  return withExtraHidden(shown, shaped, [...(carried ?? []), ...dottedPasswdRanges(shaped)], true);
}

/**
 * hideDottedPasswdAfter for a printer whose output must print again unchanged (a stored range is refused when it does not): a
 * value hidden at the end of an address can turn it into another kind, so it is printed until it stays the same, or `otherwise`.
 */
export function hideDottedPasswdUntilStable<T extends string | undefined>(text: T, print: (text: NoInfer<T> | string) => string, otherwise: string): string {
  let plain = "";
  let shown = hideDottedPasswdAfter(() => (plain = print(text)));
  if (shown === plain) return shown;
  for (let round = 0; round < 5; round++) {
    const before = shown;
    shown = hideDottedPasswdAfter(() => print(before));
    if (shown === before) return shown;
  }
  return otherwise;
}

// GitLab #2188 fix round 1 (342-R1-2, 342-S1-2): `carried` are values the after-pass would have collected from text the
// caller does not pass (redactSecretsTail's text before its window). They join the same after-pass list, so they are
// hidden wherever they occur and the cover decides on the union, as it would over the whole text.
//
// GitLab #2411: the held values (`configuredSecrets`) are found on the text as given and their characters join what the
// pattern rules hide on that same text. Hidden first, as before, a held value that is a credential's anchor (`password`,
// `Bearer `, an `AKIA` or JWT head) took the anchor away and the secret after it printed; hidden after the rules, a held
// value that holds a part the rules hide (`<letters>AKIA<key>`, a service-account JSON with its PEM key) no longer
// matched whole and its other parts printed. The output is the pattern-only output with every character it still shows
// that a held value covers, or that the held-first output hid, hidden as well: it hides at least what each of the two
// orders hid, and every held value whole.
const MARKER = "[REDACTED]";
function redactCarrying(text: string, configuredSecrets: readonly string[], carried: readonly string[]): string {
  // GitLab #2495 (461-S2-1's rule): the after-pass values, and whether their total passes the cover budget, are main's
  // (the quoted-value pass off); the quoted values a scheme tail holds are hidden by value on top.
  // GitLab #3038 (154-S3-1): a value that is part of the marker's own text (a sample key whose body is the placeholder word
  // REDACTED) would be found inside every marker already written and turn it into `[[REDACTED]]`, which no placement of a
  // second reading fits. The key it came from is hidden whole by its block, so the word alone is not carried.
  const after = [...carried, ...withoutQuotedPass(() => afterPassValues(text))].filter((value) => !MARKER.includes(value));
  const afterSet = new Set(after);
  const quotedAfter = quotedPass.read ? schemeCredentialValues(text).filter((value) => !afterSet.has(value) && !MARKER.includes(value)) : [];
  const rules = (held: readonly string[]): string => {
    const out = redactSecretsWith(text, held, true);
    const asMain = after.length === 0 ? out : redactConfiguredSecrets(out, after);
    return quotedAfter.length === 0 ? asMain : redactConfiguredSecrets(asMain, quotedAfter);
  };
  const patterns = rules([]);
  const held = coveredBy(text, configuredSecrets);
  // No held value occurs, so the held-first output is the pattern-only one.
  if (held === undefined || !held.includes(1)) return patterns;
  return withAlsoHidden(patterns, text, held, rules(configuredSecrets));
}

// Where each run of `redacted`'s shown text (its pieces between `[REDACTED]` markers) lies in `text`, which every
// redaction pass rewrites only by putting a marker in place of a stretch of it (an http query's `#` is written `?`, so
// both are read as `?` here). A piece can lie in more than one place: `left` holds its earliest place and `right` its
// latest, over every reading that places all the pieces in order, the first at the start and the last at the end.
// Undefined when no reading exists, which no pass gives.
interface PieceSpan {
  pieces: string[];
  left: number[];
  right: number[];
}
function piecesIn(text: string, redacted: string): PieceSpan | undefined {
  const plain = text.replaceAll("#", "?");
  const pieces = redacted.split("[REDACTED]");
  const read = pieces.map((piece) => piece.replaceAll("#", "?"));
  const last = pieces.length - 1;
  const left = new Array<number>(pieces.length).fill(0);
  const right = new Array<number>(pieces.length).fill(0);
  if (!plain.startsWith(read[0]!) || !plain.endsWith(read[last]!)) return undefined;
  if (last === 0) return plain === read[0] ? { pieces, left, right } : undefined;
  for (let i = 1; i < last; i++) {
    left[i] = searchForward(plain, read[i]!, left[i - 1]! + read[i - 1]!.length);
    if (left[i]! < 0) return undefined;
  }
  left[last] = right[last] = plain.length - read[last]!.length;
  if (left[last]! < left[last - 1]! + read[last - 1]!.length) return undefined;
  // Reversed by UTF-16 unit, so an index into the reversed text maps back exactly.
  const reverse = (value: string): string => value.split("").reverse().join("");
  const reversed = reverse(plain);
  for (let i = last - 1; i >= 1; i--) {
    // The latest start that ends at or before the next piece's latest start: the first match in the reversed text.
    const fromEnd = searchForward(reversed, reverse(read[i]!), plain.length - right[i + 1]!);
    if (fromEnd < 0) return undefined;
    right[i] = plain.length - fromEnd - read[i]!.length;
  }
  return { pieces, left, right };
}

// The first place at or after `from` where `needle` starts in `haystack`, or -1, in time linear in the stretch read
// (Knuth-Morris-Pratt): each search starts where the previous piece ended, so the whole text is read once.
function searchForward(haystack: string, needle: string, from: number): number {
  if (needle.length === 0) return from <= haystack.length ? from : -1;
  const border = new Int32Array(needle.length);
  for (let i = 1, k = 0; i < needle.length; i++) {
    while (k > 0 && needle.charCodeAt(i) !== needle.charCodeAt(k)) k = border[k - 1]!;
    if (needle.charCodeAt(i) === needle.charCodeAt(k)) k++;
    border[i] = k;
  }
  for (let i = from, k = 0; i < haystack.length; i++) {
    while (k > 0 && haystack.charCodeAt(i) !== needle.charCodeAt(k)) k = border[k - 1]!;
    if (haystack.charCodeAt(i) === needle.charCodeAt(k)) k++;
    if (k === needle.length) return i + 1 - k;
  }
  return -1;
}

// `patterns` with each shown character hidden that, in any place its piece can lie, stands on a character `held` covers
// or the held-first output `heldFirst` may have hidden (any character no reading of its pieces places in every reading).
// A run of hidden characters next to a marker joins that marker. Text whose pieces no reading places is hidden whole.
function withAlsoHidden(patterns: string, text: string, held: Uint8Array, heldFirst: string, keepLineBreaks = false): string {
  const shown = piecesIn(text, patterns);
  const heldFirstShown = piecesIn(text, heldFirst);
  if (!shown || !heldFirstShown) return "[REDACTED]";
  const kept = new Uint8Array(text.length);
  heldFirstShown.pieces.forEach((piece, i) => kept.fill(1, heldFirstShown.right[i]!, heldFirstShown.left[i]! + piece.length));
  const hiddenBefore = new Int32Array(text.length + 1);
  for (let i = 0; i < text.length; i++) hiddenBefore[i + 1] = hiddenBefore[i]! + (held[i] || !kept[i] ? 1 : 0);
  // The output as pieces of shown text and gaps; a gap counts the pattern-only markers in it and whether a character
  // this pass hides joins it. A gap holding only markers keeps them as they were, one each; any other is one marker.
  const parts: (string | { markers: number; joined: boolean })[] = [];
  const gap = (): { markers: number; joined: boolean } => {
    const tail = parts.at(-1);
    if (typeof tail === "object") return tail;
    const opened = { markers: 0, joined: false };
    parts.push(opened);
    return opened;
  };
  shown.pieces.forEach((piece, i) => {
    if (i > 0) gap().markers++;
    for (let k = 0; k < piece.length; k++) {
      if (hiddenBefore[shown.right[i]! + k + 1]! - hiddenBefore[shown.left[i]! + k]! > 0 && !(keepLineBreaks && piece[k] === "\n")) gap().joined = true;
      else if (typeof parts.at(-1) === "string") parts[parts.length - 1] += piece[k]!;
      else parts.push(piece[k]!);
    }
  });
  return parts.map((part) => (typeof part === "string" ? part : part.joined ? "[REDACTED]" : "[REDACTED]".repeat(part.markers))).join("");
}
const afterPassValues = (text: string): string[] => [...privateKeyPieces(text), ...schemeCredentialValues(text)];

// Review 317-R1-3/317-S1-3 (round 1): GitLab #2149's PGP rule changed main's PEM rule, so a block now hidden whole
// joined the text around it and a credential word's value printed where main hid it. Main's rules stay as they were;
// after every pass, each private-key block (a PGP block too, the END carrying the BEGIN line's label; a block cut short
// or holding another BEGIN runs to the text's end) is hidden by value, the whole block and each body run of 8 or more
// characters. Hiding by value after the passes can only add to what they hid.
const PRIVATE_KEY_BLOCK = /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----(?:(?!-----BEGIN )[\s\S])*?(?:-----END \1-----|-----BEGIN [\s\S]*$|$)/g;
function* privateKeyPieceStream(text: string): Generator<string> {
  if (!text.includes("PRIVATE KEY")) return;
  for (const block of text.matchAll(PRIVATE_KEY_BLOCK)) {
    yield block[0];
    yield* keyBodyRuns(block[0].replace(/^-----BEGIN [^-]*-----/, "").replace(KEY_BODY_END, ""));
  }
}
const KEY_BODY_END = /-----END [^-]*-----$/;
const keyBodyRuns = (body: string): string[] => body.split(/[\s"'`,;]+|\\n/).filter((run) => run.length >= MIN_BARE_SECRET);
const privateKeyPieces = (text: string): string[] => [...new Set(privateKeyPieceStream(text))];

// Review 317-R1-5 (round 1): main's Authorization rule takes the first run after the scheme, so in
// `authorization: Bearer = <token>` it hides the `=` and the token prints. The fix pipeline's retired scrubber hid it.
// The rule main shares is left as it is; the credential after a `=` or `:` that follows the scheme is hidden by value
// afterwards, at 8 or more characters as the credential words need. The same rule hides a credential word that follows
// the scheme (`authorization: Bearer token <secret>`), so its value is never read; the credential words are read again
// over the text after the scheme, up to the line's end and at most SCHEME_TAIL characters, and their values are hidden by
// value too.
//
// GitLab #2188 fix round 1: every range credentialRanges and insideRanges return starts at a match of one of the two
// credential-word lists, and CREDENTIAL_WORD holds every word of CREDENTIAL_WORD_MAIN, so a tail holding no
// CREDENTIAL_WORD is skipped unread: the same values, without six passes over a tail that has none (a log of distinct
// `Authorization: Bearer <token>` lines).
//
// GitLab #2241: every pattern of those passes that yields a range is a credential word, its separators and (looked
// ahead to or read) eight value characters, and `secret` takes its suffix whole in each. So a tail with no such run
// anywhere yields nothing and is skipped unread: a curl log's `Bearer <jwt>; password reset flow` holds the word, not a
// value. `work`, when given, counts what the read costs (redactSecretsTail's pre-pass): each tail's characters once as
// they are tested, then SCHEME_TAIL_PASSES times more if the passes read them, and the read stops once the count passes
// `limit`. A tail the passes already read is not read again, since the same tail gives the same values.
//
// GitLab #2250: under `work`, a tail is read from its first such run (CREDENTIAL_VALUE_AHEAD's match), so tails that differ
// only before it (a request id after `authorization`, a per-request token) are the same text and read once. The values
// are the same: no pass yields a range before that run, a word read there without a value moves no pass's state (it
// only skips its own characters, and only a `secret` suffix can cover a later word, which then ends where that word does,
// so it holds the same value), and what a pass reads before a word is the character in front of it and the run of
// [A-Za-z0-9_] it is in with the two characters before that run (credentialValueRanges' `$` and `${`), all kept.
interface SchemeTailWork {
  spent: number;
  readonly limit: number;
  readonly read: Set<string>;
}
function* schemeCredentialStream(text: string, work?: SchemeTailWork): Generator<string> {
  for (const match of text.matchAll(/authorization["'\s:=]+(?:basic|bearer)(\s*[=:][\s=:]*([^\s"',;]+))?/gi)) {
    if (match[2] !== undefined && match[2].length >= MIN_BARE_SECRET) yield match[2];
    const from = match.index + match[0].length - (match[1]?.length ?? 0);
    const window = text.slice(from, from + SCHEME_TAIL);
    let tail = window.split("\n", 1)[0]!;
    if (work !== undefined) {
      work.spent += tail.length;
      if (work.spent > work.limit) return;
      const first = valueAhead().exec(tail);
      if (first === null) continue;
      let start = first.index;
      while (start > 0 && /[A-Za-z0-9_]/.test(tail[start - 1]!)) start--;
      tail = tail.slice(Math.max(0, start - 2));
      if (work.read.has(tail)) continue;
      work.read.add(tail);
      work.spent += SCHEME_TAIL_PASSES * tail.length;
      if (work.spent > work.limit) return;
    } else if (!valueAhead().test(tail)) {
      continue;
    }
    for (const [start, end] of [...credentialRanges(tail), ...insideRanges(tail), ...quotedValueRanges(tail)]) if (end - start >= MIN_BARE_SECRET) yield tail.slice(start, end);
  }
}
const schemeCredentialValues = (text: string): string[] => [...schemeCredentialStream(text)];
const SCHEME_TAIL = 512;
const SCHEME_TAIL_PASSES = 7;
const CREDENTIAL_VALUE_AHEAD = new RegExp(CREDENTIAL_WORD + String.raw`["'\s:=]+(?=[^\s"']{8})`, "i");
// With quotedValueRanges' form too (GitLab #2495): separators that end in a quote, then 8 characters of the line. Main's
// form alone while the pass is off, so a tail is read, and its work counted, as main reads it.
const QUOTED_VALUE_AHEAD = new RegExp(CREDENTIAL_WORD + String.raw`(?:["'\s:=]+(?=[^\s"']{8})|(?:["'\s:=]|\\["'])*\\?["'](?=[^\n]{8}))`, "i");
const valueAhead = (): RegExp => (quotedPass.read ? QUOTED_VALUE_AHEAD : CREDENTIAL_VALUE_AHEAD);

// `readInside: false` is redactSecrets without the GitLab #2090 passes, for the line redactor to see which label the
// redaction before them would have held.
// `report` and `failClosedAll` are redactCredentialWords' (GitLab #2252, 353-R2-2: the line redactor follows the whole
// text's path from line to line).
function redactSecretsWith(text: string, configuredSecrets: readonly string[], readInside: boolean, report?: (path: CredentialReport) => void, failClosedAll = false): string {
  const configured = redactConfiguredSecrets(text, configuredSecrets);
  // 283-R3-1: main's rules, as main applied them: every userinfo region hidden whole (URL_USERINFO reads main's regions)
  // and main's token patterns only. Main's credential pass reads this text too, for the values main hid.
  const asMain = rewriteBeforeCredentialWords(configured, (scheme) => `${scheme}[REDACTED]@`, MAIN_SECRET_PATTERNS);
  return redactCredentialWords(rewriteBeforeCredentialWords(configured, redactUserinfo, SECRET_PATTERNS), asMain, readInside, report, failClosedAll);
}

// GitLab #2744: the credential words above read `word`, a separator of quotes, spaces, `:` and `=`, then a value. One rule
// for the other places a value sits: the value side of a key, assignment or call argument whose NAME ends in a credential
// name (the name read in any case, with or without `_`, `-` or `.` inside a word: `passPhrase`, `pass_phrase`, `API-KEY`).
//
// The decision rule: a literal, or a right side that is not provably code, is HIDDEN; a right side that is provably code
// (a call, a property path, a keyword such as `await`, a variable, a lambda's body) is left readable; and a limit never
// turns a hide into a print: a quoted value with no closing quote, or longer than the window read, is hidden to the end of
// its line, a gap, name, operator run, value or chain is read to its end, and a command whose context is not in view is
// read as the credential's. The pass is still linear: every name expression starts only at the start of a run of name
// characters (`(?<![\w.-])`), the key is read atomically, every head resumes past the value it read, and a search for a
// closing quote or a line end is shared by the heads that follow it. The operator is a class, not a list: any run of
// operator characters ending in `=` or the full-width `＝` (`??=`, `||=`, `.=`, `<<=`, `=>`), `<-`, or a colon (a
// comparison is not one), with any Unicode blank around it. Only a marker is put in a value's place, so the redaction
// passes that line text up with its output still do. Each ambiguous shape that is hidden on purpose is a row of the
// differential table in `src/secret-redact.test.ts`.
const CREDENTIAL_NAME_ENDINGS = ["password", "passwd", "passphrase", "token", "secret", "apikey"];
// A name that is a credential only with one of these in front of `key` (`cacheKey` and `sortKey` are not).
const CREDENTIAL_KEY_QUALIFIERS = ["signing", "access", "encryption", "decryption", "master", "private", "secret", "auth", "session", "service", "license", "hmac", "jwt", "crypto", "shared", "client"];
const CALL_VERBS = new Set(["set", "with", "add", "use", "update", "init", "from", "configure"]);
const nameWords = (name: string): string[] =>
  name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
// "strong": any literal is hidden. "weak": a name that is also an ordinary word or a plain key (`pass`, `masterKey`), hidden
// when the value is quoted or holds a digit or symbol.
function credentialNameStrength(name: string): "strong" | "weak" | undefined {
  const flat = name.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (CREDENTIAL_NAME_ENDINGS.some((ending) => flat.endsWith(ending))) return "strong";
  if (CREDENTIAL_KEY_QUALIFIERS.some((qualifier) => flat.endsWith(`${qualifier}key`))) return "weak";
  const last = nameWords(name).at(-1);
  return last === "pass" || last === "pwd" ? "weak" : undefined;
}
const OPERATOR = String.raw`(?:(?:[?|&*/%^+.:-]|<<|>>)*[=＝](?:>|(?!=))|<-(?!-)|[:：](?![:/]))`;
const ASSIGN_HEAD = new RegExp(String.raw`(?<![\w.-])[.-]*(?=([A-Za-z_][\w.-]*))\1((?:\\?["'\]}])*)[^\S\n]*(${OPERATOR})[^\S\n]*`, "g");
const CALL_HEAD = /(?<!\w)([A-Za-z_]\w*)[^\S\n]*\([^\S\n]*/g;
// `config.set("passphrase", "value")`: a credential-named string literal as the first argument, the value second.
const KEYED_CALL_HEAD = /\([^\S\n]*(["'])([A-Za-z_][\w.-]*)\1[^\S\n]*,[^\S\n]*/g;
const LONG_FLAG_HEAD = /(?<![\w-])--(?:password|passwd|passphrase|token|secret|api-?key|auth-token|access-token|client-secret)[^\S\n]+/gi;
// `-p` is a password only where the command's own syntax says so: mysql's takes it attached (`-pVALUE`; `-p db` is a
// database name), sshpass's attached or after a space.
const SHORT_FLAG_HEAD = /(?<![\w-])-p([^\S\n]*)(?=[^\s-])/g;
const CREDENTIAL_WORD_ANYWHERE = /bearer|token|api[_-]?key|password|passwd|pwd|secret/i;
const PROPERTY_PATH = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;
const CODE_KEYWORD = /^(?:await|try|yield|new|not|typeof|async|void|delete|function|lambda|true|false|null|nil|none|undefined|this|self)$/i;
const OPERATOR_WORD_AHEAD = /^[^\S\n]+(?:or|\|\||\?\?)(?![\w])/;
const BARE_VALUE = /[^\s"'`,;)\]}]+/y;
const CONNECTOR = /[^\S\n]*(?:\?\?|\|\||\bor\b|\+|\.)[^\S\n]*/y;
const STRING_PREFIX = /[bBrRuUfF]/;
// A template literal is read as a value when it closes on its line and what follows is code's punctuation.
const TEMPLATE_END = /[^\S\n]*(?:[,})\];\n]|$)/y;
const TEMPLATE_LIMIT = 2048;

// The value ranges of every such shape in `text`. They join quotedValueRanges' ranges, so they are hidden on top of main's
// redaction wherever the quoted pass is (the decisions made on main's redaction stay main's).
function assignedValueRanges(text: string): [number, number][] {
  if (!/[=:＝：(]|<-|-p|--/.test(text)) return [];
  const ranges: [number, number][] = [];
  // Where the next `needle` lies at or after `from`, or text.length; a search that ended at or past a later start is shared.
  const searched = new Map<string, { from: number; at: number }>();
  const next = (needle: string, from: number): number => {
    const last = searched.get(needle);
    if (last !== undefined && from >= last.from && from <= last.at) return last.at;
    const found = text.indexOf(needle, from);
    const at = found < 0 ? text.length : found;
    searched.set(needle, { from, at });
    return at;
  };
  // The value that starts at `at`: a quoted literal (its inside) or, when `bare`, a bare token. `end` is where the scan resumes.
  const valueAt = (at: number, bare: boolean): { start: number; end: number; quoted: boolean } | undefined => {
    let p = at;
    for (let i = 0; i < 2; i++) {
      if (STRING_PREFIX.test(text[p] ?? "") && /^(?:\\?["'`]|[bBrRuUfF]\\?["'`])/.test(text.slice(p + 1, p + 4))) p++;
      else break;
    }
    const escaped = text[p] === "\\" && /["'`]/.test(text[p + 1] ?? "");
    const quote = escaped ? text[p + 1]! : text[p];
    if (quote === '"' || quote === "'" || quote === "`") {
      const from = p + (escaped ? 2 : 1);
      const closer = escaped ? `\\${quote}` : quote;
      const eol = next("\n", from);
      let close = next(closer, from);
      while (!escaped && close < eol && text.charAt(close - 1) === "\\") close = next(closer, close + 1);
      if (quote === "`") {
        // A backtick in prose marks code (`passphrase:` in a comment): only a template literal that closes on its line and is
        // followed by code's punctuation is a value, and one that holds nothing but placeholders is code.
        TEMPLATE_END.lastIndex = close + 1;
        if (close >= eol || !TEMPLATE_END.test(text) || close === from) return undefined;
        const content = text.slice(from, close);
        if (content.length <= TEMPLATE_LIMIT && !/[A-Za-z0-9]/.test(content.replace(/\$\{[^}]*\}/g, ""))) return undefined;
        return { start: from, end: close, quoted: true };
      }
      if (close < eol) return close === from ? undefined : { start: from, end: close, quoted: true };
      // No closing quote: the value runs to the line's end.
      return eol > from ? { start: from, end: eol, quoted: true } : undefined;
    }
    if (!bare) return undefined;
    BARE_VALUE.lastIndex = p;
    const match = BARE_VALUE.exec(text);
    return match ? { start: p, end: p + match[0].length, quoted: false } : undefined;
  };
  const add = (value: { start: number; end: number } | undefined): number => {
    if (value === undefined) return 0;
    if (!holdsMarker(text.slice(value.start, value.end))) ranges.push([value.start, value.end]);
    return value.end;
  };
  // `?? "fallback"`, `|| "fallback"`, `+ "tail"`: every literal that joins the value is part of it.
  const chained = (from: number): number => {
    let at = from;
    // The closing quote of the value just read.
    if (text[at] === "\\" && /["'`]/.test(text[at + 1] ?? "")) at += 2;
    else if (/["'`]/.test(text[at] ?? "")) at++;
    for (;;) {
      CONNECTOR.lastIndex = at;
      const connector = CONNECTOR.exec(text);
      const joined = connector ? valueAt(at + connector[0].length, false) : undefined;
      if (joined === undefined) break;
      at = add(joined);
      if (/["'`]/.test(text[at] ?? "")) at++;
    }
    return at;
  };
  // Each head's value is skipped past, so no start is read twice.
  const each = (head: RegExp, visit: (match: RegExpExecArray, end: number) => number): void => {
    head.lastIndex = 0;
    for (let match = head.exec(text); match; match = head.exec(text)) {
      const end = match.index + match[0].length;
      head.lastIndex = Math.max(end, visit(match, end));
    }
  };
  // A bare right side that is provably code, not a value: a call, a property path, a keyword (`await call(x)`, `new X`), a
  // variable (`$suffix`), a negation, a token that an operator word continues (`passphrase or default`), or, after `=>` with
  // an unquoted name, a lambda's body (`secret => secret`).
  const provablyCode = (token: string, end: number, op: string, closers: string): boolean =>
    token.includes("(") || PROPERTY_PATH.test(token) && !/\d/.test(token) || CODE_KEYWORD.test(token) || /^[$@!]/.test(token)
    || (op === "=>" && closers === "") || (/^[A-Za-z_]+$/.test(token) && OPERATOR_WORD_AHEAD.test(text.slice(end, end + 16)));
  each(ASSIGN_HEAD, (match, end) => {
    const [, key, closers, op] = match as unknown as [string, string, string, string];
    const strength = credentialNameStrength(key);
    if (strength === undefined) return 0;
    const colon = /^[:：]$/.test(op);
    // Where the words above already decide (`:` or `=` after a name that holds one of them), they stay the rule: they leave
    // `"newPassword": "New Password"`, `open /etc/passwd: permission denied` and `PWD=/home/app` readable on purpose.
    if (/^[:=]{1,2}$/.test(op) && !/[\]}]/.test(closers) && CREDENTIAL_WORD_ANYWHERE.test(key)) return 0;
    const value = valueAt(end, true);
    if (value === undefined) return 0;
    if (!value.quoted) {
      const token = text.slice(value.start, value.end);
      // `{`, `[`, `<` and `(` open an object, a list, a type or an expression: code, not a value.
      if (token.startsWith("[REDACTED") || /^[{[<(]/.test(token)) return value.end;
      if (provablyCode(token, value.end, op, closers)) return colon ? value.end : chained(value.end);
      // After a colon a bare token is as likely a type (`passphrase: Uint8Array`) as a value: only a long mixed run is read.
      if (colon && !(token.length >= 12 && /\d/.test(token) && /[A-Za-z]/.test(token))) return value.end;
      if (strength === "weak" && !/[^A-Za-z-]/.test(token)) return value.end;
    }
    return chained(add(value));
  });
  each(CALL_HEAD, (match, end) => {
    const fn = match[1]!;
    const words = nameWords(fn);
    const last = words.at(-1);
    // `withRejectedPass(...)` and `t.pass(...)` name a pass or a test, not a password: a call is read for a strong name or a key.
    const named = credentialNameStrength(fn) !== undefined && last !== "pass" && last !== "pwd" && ((words.length === 1 && last !== "token") || CALL_VERBS.has(words[0]!));
    return named ? add(valueAt(end, false)) : 0;
  });
  each(KEYED_CALL_HEAD, (match, end) => (credentialNameStrength(match[2]!) !== undefined ? add(valueAt(end, false)) : 0));
  each(LONG_FLAG_HEAD, (_match, end) => {
    const value = valueAt(end, true);
    if (value === undefined || text[end] === "-") return 0;
    return value.quoted || value.end - value.start >= 8 ? add(value) : value.end;
  });
  // The command a `-p` belongs to is whatever follows the last pipe, semicolon, ampersand or newline before it, however far back
  // that is. The text is read once, forward, from one flag to the next, so the cost stays linear; a command that is not
  // named (`gcc ... -pthread`) is left as main leaves it.
  let scanned = 0;
  let mysqlLike = false;
  let sshpassLike = false;
  each(SHORT_FLAG_HEAD, (match, end) => {
    for (let at = scanned; at < match.index; at++) {
      if (text[at] === "\n" || text[at] === "|" || text[at] === ";" || text[at] === "&") {
        mysqlLike = false;
        sshpassLike = false;
        scanned = at + 1;
      }
    }
    const chunk = text.slice(scanned, match.index);
    mysqlLike ||= /\b(?:mysql|mysqldump|mysqladmin|mariadb|sshpass)\b/.test(chunk);
    sshpassLike ||= /\bsshpass\b/.test(chunk);
    scanned = match.index;
    if (!(match[1] === "" ? mysqlLike : sshpassLike)) return 0;
    const value = valueAt(end, true);
    if (value === undefined || /^\d{1,5}:\d{1,5}$/.test(text.slice(value.start, value.end))) return 0;
    return add(value);
  });
  return ranges;
}

// GitLab #2756: shapes every pass above leaves readable. A name with a suffix (`password2`, `PASSWORD_PROD`), a value behind
// a TypeScript annotation, a cast, a converting call, `await` or an empty string it is joined to, a bare value after `=>`,
// `>>>=` or `->` or behind `!`, `@` or `$`, a quoted value of several words after a compound name (`dbPassword`), a key
// quoted with doubled escapes, a value on the line after its name, a heredoc opened on a line that names a credential, a
// setter's bare second argument, a credential passed by position to a login or connect call, a long flag main's list does
// not name (`--secret-key`), a header name (`Ocp-Apim-Subscription-Key:`), a `-p` value that looks like a password
// whatever the command, and mysql's `-p` after a `;` inside quotes.
//
// These ranges are read on the original text and hidden once on top of the finished output of the rules above, read on
// that same text (withWideHidden, redactSecretsKeepingNames, hideQuotedValues, redactSecretsTail and the line redactor's
// extra ranges): no rule above changes or reads them, so the output hides at least what it hid before. Where a body
// is ambiguous the value is hidden, and no length limit turns a hide into a print. Every expression starts only at the
// start of a run (a lookbehind on name characters, `<<`, `(`, `-`) or at a sticky index, every head resumes past what it
// read, and every search for a line end or a closing quote is shared by the heads that follow it (forwardSearch), so the
// pass stays linear in the text.
const WIDE_NAME_SUFFIXES = new Set(["prod", "production", "dev", "development", "test", "testing", "stage", "staging", "local", "old", "new", "backup", "bak", "primary", "secondary", "default", "live", "sandbox", "qa", "uat", "alt", "override", "value", "val", "str", "string", "raw", "plain", "plaintext", "encoded", "b64", "base64", "hex", "env", "current", "next", "prev", "previous", "tmp", "temp"]);
const WIDE_KEY_QUALIFIERS = ["subscription", "consumer", "storage", "account", "webhook", "deploy", "ssh", "gpg", "pgp"];
// A credential name read past trailing digits and environment or encoding suffixes (`password2`, `PASSWORD_PROD`,
// `db_password_2`), and a key with a qualifier the list above adds.
function wideNameStrength(name: string): "strong" | "weak" | undefined {
  const words = nameWords(name);
  while (words.length > 1 && (/^\d+$/.test(words.at(-1)!) || WIDE_NAME_SUFFIXES.has(words.at(-1)!))) words.pop();
  const last = (words.pop() ?? "").replace(/\d+$/, "");
  if (last === "") return undefined;
  words.push(last);
  const strength = credentialNameStrength(words.join("_"));
  if (strength !== undefined) return strength;
  const flat = words.join("");
  return WIDE_KEY_QUALIFIERS.some((qualifier) => flat.endsWith(`${qualifier}key`)) ? "weak" : undefined;
}
// Main's operator class, with `>>>=` and `->` as well.
const WIDE_OPERATOR = String.raw`(?:(?:[?|&*/%^+.:-]|<<|>>>?)*[=＝](?:>|(?!=))|<-(?!-)|->(?![>-])|[:：](?![:/]))`;
const WIDE_HEAD = new RegExp(String.raw`(?<![\w.-])[.-]*(?=([A-Za-z_][\w.-]*))\1((?:\\*["'\]}])*)[^\S\n]*(${WIDE_OPERATOR})[^\S\n]*`, "g");
// A key the passes above read when a separator follows it directly. Read on the key's last 64 characters: a cut can only
// fail to see the word, which leaves the value to this pass.
const MAIN_WORD_AT_END = /(?:bearer|token|api[_-]?key|password|passwd|pwd|secret[_-]?[A-Za-z_-]*)$/i;
// Calls that hand their argument through as the value (a conversion, a decoder, a wrapper type), by their last name.
const WRAPPING_CALLS = new Set(["string", "str", "bytes", "bytearray", "from", "decode", "encode", "b64decode", "b64encode", "urlsafe_b64decode", "atob", "btoa", "unhexlify", "fromhex", "frombase64string", "secret", "secretstr", "secretstring", "sensitive", "password", "some", "text", "utf8", "trim", "strip", "tostring", "tochararray", "getbytes", "frozen", "freeze", "dup"]);
const WRAPPER = /[^\S\n]*(?:(?:await|new|yield)[^\S\n]+|(?:\([^\S\n]*(?:const[^\S\n]+)?[A-Za-z_][\w:.]*(?:[^\S\n]*\*)?[^\S\n]*\)|<(?:[A-Z][\w.]*|string|any|unknown|object)>)[^\S\n]*(?=\\*["'`])|([A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)*)[^\S\n]*\([^\S\n]*|(["'])\2[^\S\n]*\+[^\S\n]*)/y;
const LONG_BARE_RUN = 256;
const SIGIL_VARIABLE = /^[$@!][A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;
const PROSE_VALUE = /^[A-Za-z][A-Za-z.,?!'’ -]*$/;
const TYPE_RUN = /[\w$.<>[\]|? \t&]*/y;
// A heredoc's opener: a quoted tag, or an upper-case tag, attached to `<<`, `<<-` or `<<~` (group 4) or after a blank
// (group 5); after a blank a quoted tag too must be upper case (`cat << 'EOF'`, not `tokens << 'end'`). A shift or an append
// (`out << key`, `(key << SHIFT)`, `fields << "password"`, `cerr << "secret" << endl;`) has the same shape, so any tag
// opens a heredoc only with a clean rest of its line and its terminator line after it.
const HEREDOC_HEAD = /(?<!<)<<([-~]?)(?:(?:[^\S\n]+(?=\\?["'][A-Z_][A-Z0-9_]*\\?["']))?(\\?["'])([A-Za-z_][\w-]*)\2|([A-Z_][A-Z0-9_]*)(?![\w(])|[^\S\n]+([A-Z_][A-Z0-9_]*)(?![\w(]))/g;
const HEREDOC_LINE_HINT = /pass|pwd|secret|token|credential|auth|key/i;
// The hint is read on the line without its heredoc openers: a tag is a delimiter its author chose (`<<ENDOFSECRETS`), not
// a name of what the body is written to, and main prints such a body.
const HEREDOC_OPENERS = new RegExp(HEREDOC_HEAD.source, "g");
// What may follow a heredoc's tag on its line: the line's end, a closing parenthesis, a shell terminator, a pipe or a
// redirection (`cat <<EOF > .env`), not an expression (`cout << KEY_SIZE;` is read so only with its terminator line, which
// an expression does not have).
const HEREDOC_LINE_REST = /[^\S\n]*(?:[)|>;&\n]|$)/y;
const KEYED_SETTER_HEAD = /\([^\S\n]*(\\*["'])([A-Za-z_][\w.-]*)\1[^\S\n]*,[^\S\n]*/g;
const POSITIONAL_CALL_HEAD = /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)[^\S\n]*\(/g;
const POSITIONAL_CALL_WORDS = new Set(["login", "logon", "signin", "authenticate", "auth", "connect", "connection", "credential", "credentials", "simple"]);
const WIDE_LONG_FLAG_HEAD = /(?<![\w-])--([A-Za-z][\w-]*)(?:[^\S\n]+|=)/g;
const WIDE_SHORT_FLAG_HEAD = /(?<![\w-])-p(?=[^\S\n]*[^\s-])/g;
const passwordLike = (token: string): boolean =>
  token.length >= 8 && !token.includes("/") && !/^[\d.:]+$/.test(token) && /[A-Za-z]/.test(token) && /[\d!@#%^&*+=?~]/.test(token);

// Where `needle` next lies at or after `from` (text.length when nowhere), a search that already reached past `from` being
// reused; each needle keeps its own, so heads that move forward read the text once per needle.
function forwardSearch(text: string): (needle: string, from: number) => number {
  const searched = new Map<string, { from: number; at: number }>();
  return (needle, from) => {
    const last = searched.get(needle);
    if (last !== undefined && from >= last.from && from <= last.at) return last.at;
    const found = text.indexOf(needle, from);
    const at = found < 0 ? text.length : found;
    searched.set(needle, { from, at });
    return at;
  };
}

// Whether a value already holds a hidden part, which ends the reading of it. The marker of a dotted key (dottedPasswdRanges)
// is none: main's rules left that value readable and hid a quoted value across it, so text hidden twice is read the same.
const DOTTED_HIDDEN = /[./][\w-]{0,64}(?:passwd|pwd)["'`\\\]]{0,20}[^\S\n]{0,8}[:=]{1,2}\s{0,8}[\\"']{0,20}\[REDACTED\]/gi;
const holdsMarker = (value: string): boolean => value.includes("[REDACTED") && (!dottedPass.read || value.replace(DOTTED_HIDDEN, "").includes("[REDACTED"));

// GitLab #4206: a literal that code ties to a credential-named value without assigning it directly. The passes
// above read a name, an operator and the value that follows, so they left these readable: a fallback
// (`process.env.JWT_SECRET || "..."`), an arm of a conditional, a default (`.default("...")`, `{ apiKey: k = "..." }`,
// `${DB_PASSWORD:-...}`), either side of a comparison, an argument of a compare call, a switch's case label, and a constant
// of an ordinary name that is compared with a credential.
//
// The rule is read from the expression, not from a list of spellings. The text is split into tokens and grouped by its
// brackets and by operator precedence; each expression then says whether it IS a credential (by its name, by the quoted name
// a lookup is given, or by a variable assigned from one) and which literals it can evaluate to. A literal is hidden when its
// expression and a credential are alternatives of one another or are compared. What only stands near a credential (another
// operand of `&&`, a label, an argument of an unrelated call) is not touched, and neither is a literal that no reader could
// take for a value (`ordinaryLiteral`). The reader is tolerant: it follows no one language's grammar, and text with an
// unclosed bracket or a cut line is read as far as it goes.
//
// It only returns ranges to hide, on top of every other rule, and none of them covers a line break. Work grows with
// the length of the text, which the growth shapes measure: tokens are read once per level of quoting (at most DEPTH_MAX), each
// group is summarised when it closes, the literals of a summary are shared, not copied (`Literals`), and walked at most once
// per level and kind of reading, and a look back over a statement stops after TYPE_ITEMS items.

/** How sure a name is: 3 for a password, secret or key, 2 for `token`, which a parser uses too, 1 for an ordinary word (`pass`, `sessionKey`). */
type NameLevel = 0 | 1 | 2 | 3;
type NameStrength = (name: string) => "strong" | "weak" | undefined;

/** `seen`: the readings (`readingBit`) that have walked it, so none walks it twice; one reading's limits say nothing of another's. */
interface CodeLiteral { from: number; to: number; kind: "text" | "number" | "regex"; seen: number; listed?: boolean }
/** `partial`: the text of an expression that also holds something else (`"NTLM " + message`). */
interface JoinedLiterals { left: Literals; right: Literals; seen: number; listed?: boolean; partial?: boolean }
type Literals = CodeLiteral | JoinedLiterals | undefined;

interface CodeValue {
  /** Whether the expression is a credential. */
  level: NameLevel;
  /** The literals it can evaluate to. */
  literals?: Literals;
  /** The literals a list, a set or an object holds. */
  items?: Literals;
  /** The literals a function expression returns. */
  returns?: Literals;
  /** The literals under a `default:` key of an options object it was given. */
  defaults?: Literals;
  /** One literal and nothing around it. */
  direct?: boolean;
  /** An identifier on its own, or the identifier that was indexed. */
  name?: string;
  /** The last name of a path, for a call. */
  last?: string;
  receiver?: CodeValue;
  /** The credential level of a literal's own text, where it is a name (`get("x-cron-secret")`). */
  named?: NameLevel;
  /** The level of the first operand of an `&&`: what follows a fallback operator is used when that is not set. */
  guard?: NameLevel;
  /** The names of what a text is joined from (`"Bearer " + EXPECTED`). */
  joinedNames?: string[];
  paren?: boolean;
  /** What a pair of braces holds. */
  block?: boolean;
  array?: boolean;
  /** A list of four or more numbers, which can be the codes of a text. */
  codes?: CodeLiteral;
  /** Names an object pattern binds to a credential key (`{ password: p }`). */
  renames?: [string, NameLevel][];
}
interface CodeOperator { op: string; lineEnds: boolean }
interface CodeKeyword { word: string }
type CodeItem = CodeValue | CodeOperator | CodeKeyword;
const isOperator = (item: CodeItem | undefined): item is CodeOperator => item !== undefined && "op" in item;
const isKeyword = (item: CodeItem | undefined): item is CodeKeyword => item !== undefined && "word" in item;
const isValue = (item: CodeItem | undefined): item is CodeValue => item !== undefined && "level" in item;

interface CodeBinding { level: NameLevel; literals: Literals; items: Literals; wanted: NameLevel; owner: CodeFrame }
interface CodeFrame {
  open: string;
  items: CodeItem[];
  args: CodeValue[];
  held: Literals;
  /** The value of the last statement, unless it was an entry with a key. */
  last?: CodeValue;
  openedAt: number;
  closedAt: number;
  /** For `[`: whether it stands against a value, and the one thing it holds. */
  glued: boolean;
  index?: CodeValue;
  /** How many numbers it holds, and whether it holds anything else. */
  numbers: number;
  mixed: boolean;
  defaults: Literals;
  renames: [string, NameLevel][];
  switchOn: NameLevel;
  inCase: boolean;
  broke: boolean;
  statements: boolean;
  bound: string[];
  /** A template literal's text so far, the level of what it substitutes, and whether it substitutes anything. */
  pieces: Literals;
  substituted: NameLevel;
  holed: boolean;
  /** The names a template substitutes. */
  names: string[];
}

const DEPTH_MAX = 4;
const TEMPLATE_SPAN = 16_384;
const TYPE_ITEMS = 16;
const NAME_HINT = /pass|pwd|secret|token|key|bearer|credential|auth/i;
const VALUE_HINT = /["'`]|\d[\d_]{3}|\$\{|\/\^?[\w\\]|\d\s*,\s*\d/;
const RELATION_HINT = /[|?=(<:]|\b(?:or|eq|ne)\b/;
const HARD_BREAK = "\u0001";

const CODE_IDENTIFIER = /[A-Za-z_$\u00aa-\uffff][\w$\u00aa-\uffff]*/y;
const CODE_NUMBER = /\d[\w.]*/y;
const CODE_OPERATOR = /\.\.\.|===|!==|<=>|\*\*=|<<=|>>>=|>>=|&&=|\|\|=|\?\?=|\?->|==|!=|<>|<=|>=|=>|->|<-|:=|&&|\|\||\?\?|\?\.|&\.|\?:|::|\+\+|--|\+=|-=|\*=|\/=|\.=|%=|\|=|&=|=~|!~|\.\.|<<|>>|[-+*/%&|^~!<>=?:.@\\#]/y;
const CODE_REGEX = /\/(?![*/\s])(?:[^\\/\n[]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){0,64}\]){1,256}\/[a-z]*/y;
const CODE_BLANKS = /[^\S\n]+/y;
const SHELL_DEFAULT = /\$\{([A-Za-z_]\w*):?[-=]/g;
const SHELL_NAME = /^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*)|\(\s*([A-Za-z_]\w*)\s*\))$/;
const DIFF_HUNK = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/;

const MEMBER_OPERATORS = new Set([".", "?.", "?->", "&.", "::", "->"]);
const FALLBACK_OPERATORS = new Set(["||", "??", "or", "?:"]);
const EQUALITY_OPERATORS = new Set(["==", "===", "!=", "!==", "<>", "=~", "!~", "eq", "ne", "in", "is", "<=>"]);
const JOINING_OPERATORS = new Set(["+", ".", "..", "~", "&", "<<"]);
const ASSIGNING_OPERATORS = new Set(["=", ":=", "||=", "??=", "+=", ".=", "<-"]);
const ARROW_OPERATORS = new Set(["=>", "->"]);
// An operator that continues a statement when it starts the next line.
const CONTINUING_OPERATORS = new Set(["||", "??", "?", ":", "?:", "+", ".", "?.", "&.", "->", "::", "&&", "==", "===", "!=", "!==", "<>", "=", "=>", "|", "?->"]);
const WORD_OPERATORS = new Set(["or", "and", "eq", "ne", "in", "if", "unless", "else", "as", "satisfies"]);
// `password is "..."`: an operator in front of a literal, a word of prose elsewhere.
const QUOTE_AHEAD = /^[^\S\n]+(?:not[^\S\n]+)?["']/;
const CODE_KEYWORDS = new Set([
  "await", "new", "return", "yield", "throw", "const", "let", "var", "val", "final", "static", "public", "private", "protected", "readonly", "export",
  "async", "def", "fn", "func", "function", "mut", "local", "my", "our", "global", "elif", "elsif", "while", "when", "case", "switch", "match", "do",
  "void", "delete", "lambda", "not", "typeof", "if", "unless", "else", "for", "assert", "class", "then", "move", "declare", "abstract", "override",
]);

const EQUAL_CALL = /^(?:\w*equals?|equalsignorecase|eql\??|\w*compare\w*|str\w*cmp|consteq\w*|timingsafe\w*|constanttime\w*|ct_?eq|tobe|matches|checkpw)$/;
const VERIFY_CALL = /^(?:verify\w*|\w*_verify|validate)$/;
const MEMBER_CALL = /^(?:includes?\??|contains\w*|has|indexof|in_array|test|match|member\??|some)$/;
const FALLBACK_CALL = /^(?:orelse\w*|or|or_else|getorelse|getordefault|unwrap_or(?:_else)?|defaultto|default|defaultvalue|defaultifempty|firstnonempty|coalesce|nvl|ifnull|withdefault|fetch|getenv|env|or_insert|getattr)$/;
// The ones whose first argument names what is looked up, and a lookup that may be given what to use instead.
const NAMED_FALLBACK_CALL = /^(?:fetch|getenv|env|getordefault|getattr|get)$/;
const LOOKUP_CALL = /^(?:get\w*|\w*(?:env|config|setting))$/;
// Calls whose result is the value they are given, or stands for it (a digest of it).
const SAME_VALUE_CALL = /^(?:trim\w*|to_?string|tostr|to_owned|to_?lower\w*|to_?upper\w*|lower|upper|strip|slice|substr\w*|normalize|as_str|as_bytes|into|unwrap|expect|string|str|bytes?|bytearray|runes?|char|from|encode|decode|b64\w*|atob|btoa|number|parseint|int|bigint|textencoder|ofnullable|option|some|digest|hexdigest|sha\d*\w*|md5|hash\w*|update|set|frozenset|of|listof|setof|arrayof|aslist|freeze|valueof|raw|secret\w*|password|cstr|c_str|getbytes|tochararray|toarray|concat|repeat|escape\w*|unescape\w*|encodeuri\w*|decodeuri\w*)$/;
// Methods that give back the text they are called on, in part or changed (`authorization.split(" ")[1]`), and functions that do so
// for one of their arguments (`re.sub("^Bearer ", "", header)`).
const TEXT_METHOD = /^(?:replace\w*|split\w*|at|pad\w*|[lr]?strip|trim\w*|match|matchall|g?sub|removeprefix|removesuffix|delete_\w+|chomp|chop|squish|presence|partition|rpartition|group|first|last|pop|shift|ok|concat|repeat|join)$/;
const TEXT_CALL = /^(?:g?sub|preg_replace|str_i?replace|explode|preg_split|ltrim|rtrim|substr|mb_substr)$/;
// The same as functions of a library (`strings.Split(header, " ")[1]`, `Regex.Replace(header, "^Bearer ", "")`).
const LIBRARY_TEXT_CALL = /^(?:split\w*|fields|replace\w*|remove(?:start|end)\w*)$/;
// A method of a password, secret or key that gives back something else: a count, a state, a position, or what it did.
const OTHER_RESULT = /^(?:length|len|size|count|bytelength|is\w*|has\w*|can\w*|should\w*|(?:starts|ends)_?with|index\w*|lastindexof|search|test|charcodeat|codepointat|get\w+|set\w*|add\w*|remove|delete|clear|push|append|insert\w*|update\w*|create\w*|save|write\w*|load\w*|list\w*|keys|entries|foreach|map|filter|find\w*|reduce|every|sort|on|once|off|then|catch|finally|focus|blur|click|type|kind|name|status|strength|score|describe|label\w*|message|error\w*|refine|superrefine|min|max|optional|nullable|nullish|meta|register|call|apply|bind)$/;
// A quoted credential name given to one of these is about the name, not a read of its value.
const NAME_ONLY_CALL = /^(?:has|is|set|add|t|i18n|translate|error|seterror|haserror|geterror|log|warn|info|debug|on|once|register|describe|it|expect|require|import|delete|remove|append|focus|setfocus|trigger|includes|contains|indexof|startswith|endswith|typeof|keyof|omit|pick|split|join|replace|test|label|placeholder|title|getbylabeltext|getbyplaceholdertext|getbytext|fill|type|click|locator)$/;
const VALUE_LIBRARY = /^(?:[A-Z]\w*|base64|binascii|encoding|crypto|hashlib|hex|utf8|strings|std|hmac|createhash|textencoder)$/;
const VALUE_MEMBER = /^(?:value|current|val|data|text|content|raw|plaintext|plain|presence|[lr]?strip|chomp|squish|first|last|to_s|freeze)$/i;
// A statement word some languages write in front of an expression with no brackets.
const LEADING_WORD = /^(?:echo|puts|print|pp?|say)$/;
// What an entry of a credentials object says about the credential, not the credential.
const ABOUT_KEY = /^(?:user(?:_?name)?|login|e?mail|name|label|type|placeholder|id|role|scope|origin|url|uri|host|port|domain|region|provider|description|title|kind|path|method|issuer|audience|algorithms?|auto_?complete|message|why|reason)$/i;
const DEFAULT_KEY = /^(?:default|fallback|defaultvalue|default_value)$/i;
const COLLECTION_NAME = /(?:credentials?|passwords|passwds|passphrases|secrets|apikeys|(?:api|access|auth|valid|allowed|admin|service|bearer|static)tokens)$/;
const STATE_NAME = /^(?:is|has|show|hide|should|needs|requires|can|toggle|forgot|missing|invalid|no)$/;
const OTHER_KEY = /(?:admin|cron|internal|root|app|bot)key$/;
const OTHER_NAME = /(?:passcode|^(?:proxy|http)?authorization|credential|secretkeybase)$/;
const HEADER_NAME = /^x-[\w-]*(?:key|auth|signature|secret|token|code|password)$/i;
const RAW_STRING_PREFIX = /^(?:[bBrRuUfFLN]|[bB][rR]|[rR][bB]|[fF][rR]|[rR][fF]|u8)$/;

// An interface label under a compound key (`newPassword: isNew ? "Choose a password" : "..."`) stays as the assignment rules leave it.
const PLAIN_LABEL = /^[A-Za-z][A-Za-z.,?!'’-]*(?: [A-Za-z.,?!'’-]+)+$/;
// A literal no reader could take for a credential: no letter or digit, one character repeated, a type or null name, a scheme or
// an encoding, a variable, or, beside a name that is also an ordinary word, a short word or a sign.
const ORDINARY_WORD = /^(?:true|false|null|undefined|none|nil|string|number|boolean|object|function|symbol|bigint|any|unknown|bearer|basic|digest|utf-?8|utf-?16le|hex|base64|base64url|ascii|latin1|binary|sha-?\d+|md5|hs\d+|rs\d+|es\d+)$/i;
function ordinaryLiteral(value: string, level: NameLevel, { pwd = false, indirect = false, entry = false }: LiteralReading = {}): boolean {
  const text = value.trim();
  if (!/[A-Za-z0-9\u00aa-\uffff]/.test(text) || /^(.)\1*$/.test(text) || text.includes("[REDACTED") || ORDINARY_WORD.test(text) || SHELL_NAME.test(text)) return true;
  if (level < 3 && indirect && !codePasswordLike(text)) return true;
  if (entry && (/\s/.test(text) || /^[A-Za-z._-]{1,7}$/.test(text))) return true;
  if (level < 3 && /^[A-Za-z_-]+$/.test(text) && (level === 1 || text.length < 8)) return true;
  return pwd && /^[/~.]/.test(text);
}
const codePasswordLike = (text: string): boolean => text.length >= 8 && /[A-Za-z]/.test(text) && /\d/.test(text) && !/\s/.test(text);
/**
 * `pwd`: a path is a working directory. `labels`: an interface label is no value. `assigned`: the whole of what a credential is
 * set to. `indirect`: known only by a use elsewhere; `entry`: one of a list that is, where a word or a sentence is vocabulary.
 */
interface LiteralReading { pwd?: boolean; labels?: boolean; assigned?: boolean; indirect?: boolean; entry?: boolean }
const readingBit = (level: NameLevel, { pwd, labels, assigned, indirect, entry }: LiteralReading): number =>
  1 << ((entry ? 2 : indirect ? 1 : assigned ? 3 + (pwd ? 1 : 0) + (labels ? 2 : 0) : 0) * 3 + level - 1);

/** The ranges of `text` that hold a literal tied to a credential, in no order. `strengthOf` is the redactor's reading of a name. */
function codeLiteralRanges(text: string, strengthOf: NameStrength): [number, number][] {
  if (!VALUE_HINT.test(text) || !NAME_HINT.test(text) || !RELATION_HINT.test(text)) return [];
  const ranges: [number, number][] = [];
  const reader = createReader(strengthOf, ranges);
  for (const view of diffSides(text)) {
    reader.read(view, 0, 0);
    shellDefaults(view, reader.levelOf, ranges);
  }
  return ranges;
}

// `${DB_PASSWORD:-value}` in a shell, a compose file or a Dockerfile.
function shellDefaults(text: string, levelOf: (name: string) => NameLevel, ranges: [number, number][]): void {
  const next = forwardSearch(text);
  SHELL_DEFAULT.lastIndex = 0;
  for (let match = SHELL_DEFAULT.exec(text); match !== null; match = SHELL_DEFAULT.exec(text)) {
    const level = levelOf(match[1]!);
    const start = SHELL_DEFAULT.lastIndex;
    if (level === 0 || text[start] === "$") continue;
    const end = Math.min(next("}", start), next("\n", start));
    const value = text.slice(start, end);
    const quote = /^(["']).*\1$/.test(value) ? 1 : 0;
    if (/^\d{1,3}$/.test(value) || ordinaryLiteral(value, level)) continue;
    ranges.push([start + quote, end - quote]);
    SHELL_DEFAULT.lastIndex = end;
  }
}

// A unified diff is read once per side, each side a text of the same length in which the other side's lines, the column of
// signs and the file headers are blanks: a value can stand on the line after its operator, with a line of the other side
// between them. File headers are told by position (outside a hunk's line counts), since a removed line can look like one. A
// hunk's heading is read with the lines below it.
function diffSides(text: string): string[] {
  if (!/^@@ -\d/m.test(text)) return [text];
  const sides = ["", ""];
  let old = 0;
  let fresh = 0;
  const blank = (line: string): string => " ".repeat(line.length);
  let changed = false;
  for (const line of text.split("\n")) {
    const hunk = DIFF_HUNK.exec(line);
    let pair: [string, string];
    if (hunk !== null) {
      old = Number(hunk[1] ?? 1);
      fresh = Number(hunk[2] ?? 1);
      const heading = HARD_BREAK + " ".repeat(hunk[0].length - 1) + line.slice(hunk[0].length);
      pair = [heading, heading];
    } else if (old <= 0 && fresh <= 0 && /^(?:diff |index |--- |\+\+\+ )/.test(line)) {
      const edge = HARD_BREAK + blank(line.slice(1));
      pair = [edge, edge];
    } else if (line.startsWith("-")) {
      old--;
      changed = true;
      pair = [` ${line.slice(1)}`, blank(line)];
    } else if (line.startsWith("+")) {
      fresh--;
      changed = true;
      pair = [blank(line), ` ${line.slice(1)}`];
    } else {
      if (!line.startsWith("\\")) {
        old--;
        fresh--;
      }
      pair = [line, line];
    }
    sides[0] += `${pair[0]}\n`;
    sides[1] += `${pair[1]}\n`;
  }
  const whole = sides.map((side) => side.slice(0, text.length));
  return changed ? whole : [whole[0]!];
}

const joinLiterals = (left: Literals, right: Literals): Literals => (left === undefined ? right : right === undefined ? left : { left, right, seen: 0 });
const partialLiterals = (rope: Literals): Literals => (rope === undefined ? undefined : { left: rope, right: undefined, seen: 0, partial: true });
const strongest = (values: readonly CodeValue[]): NameLevel => values.reduce<NameLevel>((most, { level }) => (level > most ? level : most), 0);
const NO_VALUE: CodeValue = { level: 0 };

function createReader(strengthOf: NameStrength, ranges: [number, number][]): { read: (text: string, base: number, depth: number, comment?: boolean) => void; levelOf: (name: string) => NameLevel } {
  const levels = new Map<string, NameLevel>();
  const levelOf = (name: string): NameLevel => {
    const known = levels.get(name);
    if (known !== undefined) return known;
    const short = name.slice(-128);
    const flat = short.toLowerCase().replace(/[^a-z0-9]/g, "");
    const words = short.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const strength = strengthOf(short);
    let level: NameLevel = 0;
    if (words.length > 1 && STATE_NAME.test(words[0]!)) level = 0;
    else if (strength === "strong") level = flat === "token" || flat === "bearer" ? 2 : 3;
    else if (strength === "weak") level = 1;
    else if (OTHER_KEY.test(flat) || OTHER_NAME.test(flat)) level = 3;
    levels.set(name, level);
    return level;
  };

  // `text` starts at `base` of the whole text. Code quoted inside a string or a comment is handed in as a text of its own, so
  // no search of it runs on past its end.
  const read = (text: string, base: number, depth: number, comment = false): void => {
    if (readOnce(text, base, depth, comment, false)) readOnce(text, base, depth, comment, true);
  };

  // One reading. `lineTemplates` reads a template literal only where it closes on its line: a text cut inside one (a hunk, an
  // excerpt) pairs every later backtick wrongly, so a text whose templates cross lines is read both ways. Returns whether
  // one did.
  const readOnce = (text: string, base: number, depth: number, comment: boolean, lineTemplates: boolean): boolean => {
    let crossed = false;
    const to = text.length;
    const next = forwardSearch(text);

    const hide = (rope: Literals, level: NameLevel, how: LiteralReading = {}): void => {
      if (level === 0) return;
      const bit = readingBit(level, how);
      const open: [Literals, boolean][] = [[rope, false]];
      while (open.length > 0) {
        const [node, within] = open.pop()!;
        if (node === undefined || (node.seen & bit) !== 0) continue;
        node.seen |= bit;
        if ("left" in node) {
          const inPart = within || node.partial === true;
          open.push([node.left, inPart], [node.right, inPart]);
          continue;
        }
        const value = text.slice(node.from, node.to);
        if (node.kind === "number") {
          if (value.replace(/\D/g, "").length < 4) continue;
        } else if (node.kind === "regex") {
          const body = value.replace(/^\/\^?|\$?\/[a-z]*$/g, "").replace(/\\([^A-Za-z0-9])/g, "$1");
          if (/[[\](){}*+?|]|\\[A-Za-z]/.test(body) || body.length < 6 || ordinaryLiteral(body, level, how)) continue;
        } else if (ordinaryLiteral(value, level, how) || how.labels === true && PLAIN_LABEL.test(value) || how.assigned === true && within && !codePasswordLike(value)) continue;
        const scheme = /^\s*(?:bearer|basic|token)\s+/i.exec(value)?.[0].length ?? 0;
        let at = node.from + scheme;
        for (const line of value.slice(scheme).split("\n")) {
          const lead = line.length - line.trimStart().length;
          const held = line.trim();
          if (held !== "") ranges.push([base + at + lead, base + at + lead + held.length]);
          at += line.length + 1;
        }
      }
    };

    const bindings = new Map<string, CodeBinding[]>();
    const unresolved: [string, NameLevel][] = [];
    const wantBinding = (binding: CodeValue | CodeBinding, level: NameLevel): void => {
      if ("wanted" in binding && level > binding.wanted) binding.wanted = level;
      hide(binding.literals, level, { indirect: true });
      hide(binding.items, level, { indirect: true, entry: true });
    };
    // A declaration makes a name of its own in its block; an assignment to a name already known adds to it.
    const bind = (owner: CodeFrame, name: string, value: CodeValue, declared: boolean): void => {
      const known = bindings.get(name);
      const binding = known?.at(-1);
      if (binding !== undefined && (!declared || binding.owner === owner)) {
        binding.literals = joinLiterals(binding.literals, value.literals);
        binding.items = joinLiterals(binding.items, value.items);
        if (value.level > binding.level) binding.level = value.level;
        if (binding.wanted > 0) wantBinding(value, binding.wanted);
        return;
      }
      const made: CodeBinding = { level: value.level, literals: value.literals, items: value.items, wanted: 0, owner };
      if (known === undefined) bindings.set(name, [made]);
      else known.push(made);
      owner.bound.push(name);
    };
    // `value` stands where a credential could stand: what it can be is hidden, and a constant it names with it.
    const want = (value: CodeValue, level: NameLevel, withItems = false): void => {
      if (value.level > 0 && value.literals === undefined) return;
      hide(value.literals, level);
      if (withItems) hide(value.items, level, { indirect: true, entry: true });
      if (value.level > 0) return;
      for (const name of value.joinedNames ?? (value.name === undefined ? [] : [value.name])) {
        const binding = bindings.get(name)?.at(-1);
        if (binding !== undefined) wantBinding(binding, level);
        else unresolved.push([name, level]);
      }
    };
    const related = (left: CodeValue, right: CodeValue, operator: string): void => {
      // `password in ("...", "...")` compares it with each entry.
      if (left.level > 0 && (operator !== "in" || !right.direct)) want(right, left.level, true);
      // `"name" in credential` asks for a key of it.
      if (right.level > 0 && operator !== "in") want(left, right.level, true);
    };

    const newFrame = (open: string): CodeFrame => ({
      open, items: [], args: [], held: undefined, openedAt: 0, closedAt: 0, glued: false, numbers: 0, mixed: false, defaults: undefined, renames: [], switchOn: 0, inCase: false, broke: false,
      statements: false, bound: [], pieces: undefined, substituted: 0, holed: false, names: [],
    });
    const top = newFrame("");
    const frames: CodeFrame[] = [top];
    let frame = top;
    const openCount: Record<string, number> = { "(": 0, "[": 0, "{": 0, "`": 0 };

    const primary = (items: readonly CodeItem[], lo: number, hi: number): CodeValue => {
      const values: CodeValue[] = [];
      let typed = false;
      for (let i = lo; i < hi; i++) {
        const item = items[i]!;
        if (isOperator(item)) {
          if (item.op === "as" || item.op === "satisfies") break;
          if (item.op === "!") typed = true;
          continue;
        }
        if (isKeyword(item)) {
          if (item.word === "typeof" || item.word === "not") typed = true;
          // `if (ready) return secret`: what comes before is another expression.
          else if (/^(?:return|throw|yield|then|do|else)$/.test(item.word)) {
            values.length = 0;
            typed = false;
          }
          continue;
        }
        values.push(item);
      }
      // `(string) $secret`, `[]byte(secret)`: a cast in front of the value.
      let first = 0;
      while (first < values.length - 1 && (values[first]!.paren || values[first]!.array) && values[first]!.level === 0 && values[first]!.literals === undefined && values[first]!.items === undefined) first++;
      if (typed || values.length === first) return NO_VALUE;
      // `echo $secret`, `puts ENV["SECRET"]`.
      if (values.length > first + 1 && values[first]!.receiver === undefined && values[first]!.name !== undefined && LEADING_WORD.test(values[first]!.name!)) first++;
      if (values.length === first + 1) return values[first]!;
      if (values.every((value) => value.direct)) return { level: 0, literals: values.reduce<Literals>((rope, { literals }) => joinLiterals(rope, literals), undefined) };
      // `if dev { "..." } else { env }`: the arm is its block.
      const opening = items[lo];
      if (isKeyword(opening) && opening.word === "if" && values.at(-1)!.returns !== undefined) return values.at(-1)!;
      // `ENV.fetch("SECRET") { "..." }`: a block that gives the fallback.
      const [head, block] = [values[first]!, values[first + 1]!];
      if (head.level > 0 && head.last !== undefined && FALLBACK_CALL.test(head.last) && block.returns !== undefined) {
        hide(block.returns, head.level);
        return head;
      }
      // `if password != "..." { return }`: the block of a condition with no brackets around it is no part of its last operand.
      if (block.block === true && values.length === first + 2) return head;
      return NO_VALUE;
    };

    const split = (items: readonly CodeItem[], lo: number, hi: number, at: (op: string) => boolean): [number, number][] => {
      const parts: [number, number][] = [];
      let start = lo;
      for (let i = lo; i < hi; i++) {
        const item = items[i]!;
        if (isOperator(item) && at(item.op)) {
          parts.push([start, i]);
          start = i + 1;
        }
      }
      parts.push([start, hi]);
      return parts;
    };
    const alternatives = (values: readonly CodeValue[]): CodeValue => {
      const level = strongest(values);
      const literals = values.reduce<Literals>((rope, value) => joinLiterals(rope, value.literals), undefined);
      if (level > 0) for (const value of values) if (value.level === 0) want(value, level);
      if (level > 0) hide(literals, level);
      return { level, literals, defaults: values.reduce<Literals>((rope, value) => joinLiterals(rope, value.defaults), undefined) };
    };
    // Below the fallback operators: `&&`, comparisons, then joined and other operators.
    const operand = (items: readonly CodeItem[], lo: number, hi: number): CodeValue => {
      let result = NO_VALUE;
      let guard: NameLevel | undefined;
      for (const [from, end] of split(items, lo, hi, (op) => op === "&&" || op === "and")) {
        const spans = split(items, from, end, (op) => EQUALITY_OPERATORS.has(op));
        // Python's `not` negates the whole comparison.
        if (spans.length > 1) for (let i = from; i < spans[0]![1]; i++) if (isKeyword(items[i]) && (items[i] as CodeKeyword).word === "not") spans[0]![0] = i + 1;
        const sides = spans.map(([a, b]) => joined(items, a, b));
        for (let i = 1; i < sides.length; i++) related(sides[i - 1]!, sides[i]!, (items[spans[i - 1]![1]] as CodeOperator).op);
        result = sides.length > 1 ? NO_VALUE : sides[0]!;
        guard ??= result.level;
      }
      return result.level === 0 && guard !== undefined && guard > 0 ? { ...result, guard } : result;
    };
    const joined = (items: readonly CodeItem[], lo: number, hi: number): CodeValue => {
      let start = lo;
      // A closure's parameters: `|_| "..."`.
      const opening = items[start];
      if (isOperator(opening) && opening.op === "|") {
        const body = split(items, start + 1, hi, (op) => op === "|");
        if (body.length > 1) return { level: 0, returns: primary(items, body[1]![0], hi).literals };
      }
      while (start < hi && isOperator(items[start]) && /^[-+&*@]$/.test((items[start] as CodeOperator).op)) start++;
      let others = false;
      let named = true;
      for (let i = start; i < hi; i++) {
        const item = items[i]!;
        if (isOperator(item) && !JOINING_OPERATORS.has(item.op) && !/^(?:!|as|satisfies)$/.test(item.op)) {
          others = true;
          if (item.op !== "-" && item.op !== "/") named = false;
        }
      }
      // A name with a hyphen or a path before it (`x-secret`, `old/secret`).
      if (others && named) return { level: primary(items, ...split(items, start, hi, (op) => op === "-" || op === "/").at(-1)!).level };
      if (others) {
        // A template filter: `{{ secret | default("...") }}`, `| default "..."`.
        const filters = split(items, start, hi, (op) => op === "|");
        const value = primary(items, ...filters[0]!);
        for (const [a, b] of filters.slice(1)) {
          const head = items[a];
          if (value.level === 0 || !isValue(head) || head.last === undefined || !DEFAULT_KEY.test(head.last)) continue;
          for (let i = a; i < b; i++) if (isValue(items[i])) hide((items[i] as CodeValue).literals, value.level);
        }
        return NO_VALUE;
      }
      const parts = split(items, start, hi, (op) => JOINING_OPERATORS.has(op));
      if (parts.length === 1) return primary(items, start, hi);
      const values = parts.map(([a, b]) => primary(items, a, b));
      const level = strongest(values);
      // Text joined to a credential is its prefix or suffix, not another value of it.
      const literals = level > 0 ? undefined : values.reduce<Literals>((rope, value) => joinLiterals(rope, value.literals), undefined);
      const joinedNames = values.flatMap(({ name }) => (name === undefined ? [] : [name]));
      return { level, literals: values.every((value) => value.literals !== undefined) ? literals : partialLiterals(literals), joinedNames };
    };
    const fallback = (items: readonly CodeItem[], lo: number, hi: number): CodeValue => {
      const parts = split(items, lo, hi, (op) => FALLBACK_OPERATORS.has(op));
      if (parts.length === 1) return operand(items, lo, hi);
      const values = parts.map(([a, b]) => operand(items, a, b));
      // A literal before the credential is the one that is used, or text joined to it in SQL: not a fallback for it.
      const first = values.findIndex(({ level }) => level > 0);
      if (first > 0) alternatives(values.slice(first));
      // `(secret && secret.length > 8) || "..."`: the whole is not the credential, and its fallback stands in for one.
      let guard: NameLevel = 0;
      for (const value of values) {
        if (guard > 0 && value.level === 0) want(value, guard);
        if (value.guard !== undefined && value.guard > guard) guard = value.guard;
      }
      return first > 0 ? { level: strongest(values) } : alternatives(values);
    };
    const expression = (items: readonly CodeItem[], lo: number, hi: number): CodeValue => {
      const arms: CodeValue[] = [];
      let start = lo;
      let condition = false;
      let conditional = false;
      const take = (end: number, isCondition: boolean): void => {
        if (end > start) {
          const value = fallback(items, start, end);
          // `if dev { "..." } else { env }` gives the last value of its block.
          if (!isCondition) arms.push(value.returns === undefined || value.level > 0 ? value : { ...value, literals: joinLiterals(value.literals, value.returns) });
        }
      };
      for (let i = lo; i < hi; i++) {
        const item = items[i]!;
        if (!isOperator(item)) continue;
        if (item.op === "?") take(i, true);
        else if (item.op === ":") take(i, false);
        else if (item.op === "if" || item.op === "unless") {
          take(i, condition);
          condition = true;
          start = i + 1;
          conditional = true;
          continue;
        } else if (item.op === "else") take(i, condition);
        else continue;
        conditional = true;
        condition = false;
        start = i + 1;
      }
      take(hi, condition);
      if (!conditional) return arms[0] ?? NO_VALUE;
      return alternatives(arms);
    };

    const targetOf = (items: readonly CodeItem[], lo: number, hi: number): CodeValue | undefined => {
      for (let i = hi - 1; i >= lo; i--) {
        const item = items[i]!;
        if (isValue(item)) return item;
        if (isOperator(item) && !/^(?:!|>|\*|&|\?)$/.test(item.op)) return undefined;
      }
      return undefined;
    };
    const isPwd = (name: string | undefined): boolean => name !== undefined && /pwd$/i.test(name);

    // A finished statement, argument or element: its case labels, its assignments from right to left, and its value.
    const finish = (ended: string): void => {
      const { items } = frame;
      frame.broke = false;
      const separated = ended === "," || ended === "close";
      if (!separated) frame.statements = true;
      if (items.length === 0) {
        if (frame.open === "(" && ended === ",") frame.args.push(NO_VALUE);
        return;
      }
      frame.items = [];
      let lo = 0;
      const head = items[0]!;
      // Every label of the statement (`case "a": case "b": return`).
      while (frame.switchOn > 0 && lo < items.length) {
        const first = items[lo]!;
        let end = lo;
        while (end < items.length && !(isOperator(items[end]) && ((items[end] as CodeOperator).op === ":" || ARROW_OPERATORS.has((items[end] as CodeOperator).op)) || isKeyword(items[end]) && (items[end] as CodeKeyword).word === "then")) end++;
        const arrow = isOperator(items[end]) && ARROW_OPERATORS.has((items[end] as CodeOperator).op);
        if (!(isKeyword(first) && (first.word === "case" || first.word === "when")) && !frame.inCase && !arrow) break;
        for (let i = lo; i < end; i++) if (isValue(items[i])) hide((items[i] as CodeValue).literals, frame.switchOn);
        frame.inCase = end === items.length && ended === ",";
        lo = end + 1;
      }
      if (lo >= items.length) return;
      // `case secret` / `match secret:` with no braces.
      if (isKeyword(head) && /^(?:case|match|switch|when)$/.test(head.word) && lo === 0 && frame.switchOn === 0) {
        const subject = items[1];
        if (isValue(subject) && subject.level > 0 && (items.length === 2 || items.length === 3 && isOperator(items[2]))) frame.switchOn = subject.level;
      }

      const cuts: number[] = [];
      let questions = 0;
      for (let i = lo; i < items.length; i++) {
        const item = items[i]!;
        if (!isOperator(item)) continue;
        if (item.op === "?") questions++;
        else if (item.op === ":" && questions > 0) questions--;
        else if (item.op === ":" || ASSIGNING_OPERATORS.has(item.op) || ARROW_OPERATORS.has(item.op)) {
          cuts.push(i);
          questions = 0;
        }
      }
      let value = expression(items, (cuts.at(-1) ?? lo - 1) + 1, items.length);
      let keyed = false;
      let about = false;
      const declared = isKeyword(head) && /^(?:const|let|var|val|final|static|my|local|export)$/.test(head.word);
      for (let k = cuts.length - 1; k >= 0; k--) {
        const at = cuts[k]!;
        const { op } = items[at] as CodeOperator;
        const from = k > 0 ? cuts[k - 1]! + 1 : lo;
        if (ARROW_OPERATORS.has(op)) {
          const subject = targetOf(items, from, at);
          value = { level: 0, returns: joinLiterals(value.literals, value.returns) };
          if (subject?.renames !== undefined) for (const [name, level] of subject.renames) bind(frame, name, { level }, true);
          continue;
        }
        // A comparison or a fallback can stand on the left too (`if secret == "...":`).
        if (at - from > 1) expression(items, from, at);
        const target = targetOf(items, from, at);
        if (target === undefined) continue;
        // A colon that ends a statement's head (`case "token":`, `if secret:`) gives no name a value.
        const opens = items[from];
        if (op === ":" && isKeyword(opens) && /^(?:case|when|if|elif|else|while|for|match|switch|class|def|lambda)$/.test(opens.word)) continue;
        const name = target.last ?? "";
        let level = target.direct ? target.named ?? 0 : target.level > 0 && target.paren !== true ? target.level : 0;
        let renamed = false;
        const before = k > 0 ? items[cuts[k - 1]!] as CodeOperator : undefined;
        if (level === 0 && op === "=" && before?.op === ":" && !before.lineEnds) {
          // `{ apiKey: k = "..." }` and `secret: Type = ...`.
          const key = targetOf(items, k > 1 ? cuts[k - 2]! + 1 : lo, cuts[k - 1]!);
          level = key === undefined ? 0 : key.direct ? key.named ?? 0 : key.level;
          renamed = level > 0;
        }
        const colon = op === ":";
        if (DEFAULT_KEY.test(name)) frame.defaults = joinLiterals(frame.defaults, value.literals);
        if (level > 0) {
          // A direct literal is the assignment the other rules decide.
          if (!value.direct || renamed || op === "||=" || op === "??=") {
            hide(value.literals, level, { pwd: isPwd(name), assigned: true, labels: colon && !/^(?:password|passwd|pwd|secret|token|api_?key)$/i.test(name) });
          }
          hide(value.defaults, level);
          if (op === "=" && value.array && level === 3) hide(value.items, level);
        }
        const flat = name.toLowerCase().replace(/[^a-z0-9]/g, "");
        if (value.items !== undefined && !/\s/.test(name) && COLLECTION_NAME.test(flat)) hideUnnamed(value.items);
        if (op === "=" || op === ":=") {
          if (target.renames !== undefined) for (const [alias, was] of target.renames) bind(frame, alias, { level: was }, declared);
          else if (target.name !== undefined && target.receiver === undefined && level === 0) bind(frame, target.name, value.direct || value.level > 0 || value.literals !== undefined || value.items !== undefined ? value : NO_VALUE, declared);
        }
        if (colon) {
          keyed = true;
          if (k === 0 && ABOUT_KEY.test(name)) about = true;
          const key = target.direct ? target.named ?? 0 : target.level;
          if (key > 0 && value.name !== undefined && k === 0) frame.renames.push([value.name, key]);
        }
      }
      if (cuts.length === 2 && (items[cuts[1]!] as CodeOperator).op === "=" && (items[cuts[0]!] as CodeOperator).op === ":") {
        const [key, alias] = [targetOf(items, lo, cuts[0]!), targetOf(items, cuts[0]! + 1, cuts[1]!)];
        const level = key === undefined ? 0 : key.direct ? key.named ?? 0 : key.level;
        if (level > 0 && alias?.name !== undefined) frame.renames.push([alias.name, level]);
      }
      if (frame.open === "(") {
        frame.args.push(value);
        // Handed on, not copied, where brackets hold nothing else.
        if (frame.renames.length === 0 && value.renames !== undefined) frame.renames = value.renames;
        else for (const rename of value.renames ?? []) frame.renames.push(rename);
      }
      if (frame.open === "[" || frame.open === "(" || frame.open === "{" && separated && !about) frame.held = joinLiterals(frame.held, joinLiterals(value.literals, value.items));
      frame.defaults = joinLiterals(frame.defaults, value.defaults);
      frame.last = keyed ? undefined : value;
      if (!value.direct || (value.literals as CodeLiteral).kind !== "number") frame.mixed = true;
      else frame.numbers++;
    };
    // The entries of a list or an object of credentials, less the ones that only name a credential (`secrets: ["DB_PASSWORD"]`).
    const hideUnnamed = (rope: Literals): void => {
      const open: Literals[] = [rope];
      while (open.length > 0) {
        const node = open.pop();
        if (node === undefined || node.listed) continue;
        node.listed = true;
        if ("left" in node) open.push(node.left, node.right);
        else if (levelOf(text.slice(node.from, node.to)) === 0) hide(node, 3);
      }
    };

    const call = (callee: CodeValue, args: readonly CodeValue[], group: CodeFrame): CodeValue => {
      const name = (callee.last ?? "").toLowerCase();
      const { receiver } = callee;
      const everything = receiver === undefined ? args : [receiver, ...args];
      const level = strongest(everything);
      const given: CodeValue = { level: 0, last: name };
      const defaults = group.defaults;
      // `(() => "...")()`.
      if (name === "" && callee.returns !== undefined) return { level: 0, literals: callee.returns };
      if (EQUAL_CALL.test(name) || name === "is" && receiver?.last === "Object") {
        if (level > 0) for (const value of everything) if (value.level === 0) want(value, level, true);
        return given;
      }
      if (VERIFY_CALL.test(name)) {
        if (level > 0) for (const value of args) if (value.level === 0) want(value, level);
        return given;
      }
      if (MEMBER_CALL.test(name)) {
        const asked = strongest(args);
        if (asked > 0) for (const value of everything) if (value.level === 0 && (value !== receiver || !value.direct)) want(value, asked, true);
        const pattern = args[0]?.literals;
        if (receiver !== undefined && receiver.level > 0 && pattern !== undefined && "kind" in pattern && pattern.kind === "regex") hide(pattern, receiver.level);
        // `header.match(/Bearer (.*)/)[1]` is a part of it.
        return name === "match" && receiver !== undefined ? { level: receiver.level, last: name } : given;
      }
      const lookup = NAME_ONLY_CALL.test(name) ? 0 : args.reduce<NameLevel>((most, { named }) => ((named ?? 0) > most ? named! : most), 0);
      if (FALLBACK_CALL.test(name) || name === "get" && args.length === 2) {
        const base = Math.max(level, lookup) as NameLevel;
        const offered = (NAMED_FALLBACK_CALL.test(name) && args[0]?.direct ? args.slice(1) : args).reduce<Literals>((rope, value) => (value.named ? rope : joinLiterals(rope, joinLiterals(value.literals, value.returns))), undefined);
        if (base > 0) hide(joinLiterals(offered, defaults), base);
        return { level: base, last: name, literals: joinLiterals(receiver?.literals, offered), defaults };
      }
      if (lookup > 0) {
        hide(defaults, lookup);
        if (LOOKUP_CALL.test(name)) for (const value of args.slice(args.findIndex(({ named }) => (named ?? 0) > 0) + 1)) if (value.direct) hide(value.literals, lookup);
        return { level: lookup, last: name };
      }
      if (name === "fromcharcode") return { level: 0, last: name, literals: codesOf(group) ?? args[0]?.codes };
      if (SAME_VALUE_CALL.test(name)) {
        // A method of the value, or a function or a library given it (`Buffer.from("...")`, `String(secret)`).
        if (receiver !== undefined && (receiver.level > 0 || receiver.literals !== undefined)) return { level: receiver.level, last: name, literals: receiver.literals, items: receiver.items, defaults };
        const source = args[0];
        const library = receiver === undefined || VALUE_LIBRARY.test(receiver.last ?? "");
        // `config.secret()`: a name that is also a wrapper (`Secret("...")`) reads a credential when it is given nothing.
        return { level: source === undefined ? callee.level : source.level, last: name, literals: library ? source?.codes ?? source?.literals : undefined, items: library ? source?.items : undefined, defaults };
      }
      if (receiver !== undefined && receiver.level > 0 && callee.level === 0 && (TEXT_METHOD.test(name) || receiver.level === 3 && !OTHER_RESULT.test(name))) return { level: receiver.level, last: name, defaults };
      if (TEXT_CALL.test(name) || LIBRARY_TEXT_CALL.test(name) && receiver !== undefined && VALUE_LIBRARY.test(receiver.last ?? "")) return { level: strongest(args), last: name, defaults };
      // `getSecret()`, `readPassword()`.
      return { level: callee.level, last: name, defaults };
    };
    const codesOf = (group: CodeFrame): CodeLiteral | undefined =>
      group.numbers >= 4 && !group.mixed ? { from: group.openedAt + 1, to: group.closedAt, kind: "text", seen: 0 } : undefined;

    // Where the `<` of type arguments that end here stands, or -1: looked for in the last TYPE_ITEMS items alone, since a long
    // statement can hold a `>` before every bracket.
    const typeArgumentsAt = (items: readonly CodeItem[]): number => {
      for (let i = items.length - 1; i >= 0 && i >= items.length - TYPE_ITEMS; i--) {
        const item = items[i];
        if (isOperator(item) && item.op === "<") return i;
      }
      return -1;
    };
    const lastItem = (): CodeItem | undefined => frame.items.at(-1);
    // A line break ends a statement unless an operator stands on either side of it.
    const settle = (op?: string): void => {
      if (!frame.broke) return;
      frame.broke = false;
      if (op !== undefined && CONTINUING_OPERATORS.has(op)) return;
      const last = lastItem();
      if (isOperator(last)) return;
      if (isKeyword(last) && last.word !== "return") return;
      finish("line");
    };
    const pushValue = (value: CodeValue): void => {
      settle();
      frame.items.push(value);
    };
    const pushOperator = (op: string): void => {
      settle(op);
      frame.items.push({ op, lineEnds: false });
    };
    const literal = (start: number, end: number, kind: CodeLiteral["kind"]): CodeValue => {
      const value: CodeValue = { level: 0, literals: { from: start, to: end, kind, seen: 0 }, direct: true };
      if (kind === "text" && end - start <= 128 && end > start) {
        const inside = text.slice(start, end);
        const variable = SHELL_NAME.exec(inside);
        if (variable !== null) return { level: levelOf((variable[1] ?? variable[2] ?? variable[3])!), last: inside };
        // A configuration key is named by its last part (`Jwt:Secret`, `app/db/password`), less an index (`Jwt:Secrets:0`). One
        // that starts with a slash is left alone: a route (`/reset/password`) is written so.
        if (/^[\w.$-]+(?:(?:::?|\/)[\w.$-]+)*$/.test(inside)) {
          const key = inside.replace(/(?::\d+)+$/, "");
          const part = key.slice(Math.max(key.lastIndexOf(":"), key.lastIndexOf("/")) + 1);
          value.named = Math.max(levelOf(part), HEADER_NAME.test(part) ? 3 : 0) as NameLevel;
        }
        value.last = inside;
      }
      return value;
    };
    // Code quoted inside a string, a template or a comment is read as a text of its own.
    const inner = (start: number, end: number, asComment = false, inside = text.slice(start, end)): void => {
      if (depth + 1 >= DEPTH_MAX || end - start < 12) return;
      if (VALUE_HINT.test(inside) && NAME_HINT.test(inside) && RELATION_HINT.test(inside)) read(inside, base + start, depth + 1, asComment);
    };

    const openFrame = (open: string, openedAt: number): void => {
      const made = newFrame(open);
      made.openedAt = openedAt;
      if (open === "{") {
        // The parameters of the function this brace opens, and the subject of its switch.
        let at = frame.items.length - 1;
        while (at >= 0 && isOperator(frame.items[at]) && ARROW_OPERATORS.has((frame.items[at] as CodeOperator).op)) at--;
        const before = frame.items[at];
        if (isValue(before) && before.renames !== undefined) for (const [name, level] of before.renames) bind(made, name, { level }, true);
        const subject = frame.items.at(-1);
        const verb = frame.items.at(-2);
        if (isValue(subject) && subject.level > 0 && isKeyword(verb) && /^(?:switch|match|when)$/.test(verb.word)) made.switchOn = subject.level;
      }
      frames.push(made);
      frame = made;
      openCount[open]!++;
    };
    const unbind = (closed: CodeFrame): void => {
      for (const name of closed.bound) {
        const known = bindings.get(name)!;
        known.pop();
        if (known.length === 0) bindings.delete(name);
      }
    };
    const closeFrame = (at: number): void => {
      if (frame.open === "[" && frame.held === undefined) {
        const [first, second] = frame.items;
        // `params[:password]` reads by a name as `params["password"]` does.
        if (frame.items.length === 2 && isOperator(first) && first.op === ":" && isValue(second)) frame.index = { level: 0, named: second.level, last: second.last, direct: true };
        else if (frame.items.length === 1 && isValue(first)) frame.index = first;
      }
      finish("close");
      const closed = frame;
      closed.closedAt = at;
      frames.pop();
      frame = frames.at(-1)!;
      openCount[closed.open]!--;
      unbind(closed);
      if (closed.open === "{" && frame.open === "`") {
        const level = closed.last?.level ?? 0;
        if (level > frame.substituted) frame.substituted = level;
        if (level === 0) frame.pieces = joinLiterals(frame.pieces, closed.last?.literals);
        if (level === 0 && closed.last?.name !== undefined) frame.names.push(closed.last.name);
        return;
      }
      const last = lastItem();
      const attached = !frame.broke && isValue(last) && !last.direct;
      if (closed.open === "(") {
        if (attached) {
          frame.items.pop();
          const value = call(last, closed.args, closed);
          if (closed.renames.length > 0) value.renames = closed.renames;
          frame.items.push(value);
          return;
        }
        const only = closed.args.length === 1 ? closed.args[0]! : undefined;
        const value: CodeValue = only !== undefined ? { ...only, direct: false, paren: true } : { level: 0, items: closed.held, paren: true };
        if (closed.renames.length > 0) value.renames = closed.renames;
        pushValue(value);
        return;
      }
      if (closed.open === "[") {
        if (attached && closed.glued) {
          frame.items.pop();
          // A quoted key is the name of what is read; any other index reads an entry of the value.
          const key = closed.index?.direct === true && (closed.index.literals as CodeLiteral | undefined)?.kind !== "number";
          frame.items.push(key ? { level: closed.index!.named ?? 0, last: closed.index!.last } : { level: last.level, name: last.name, last: last.last, literals: last.array ? last.items : undefined });
          return;
        }
        pushValue({ level: 0, items: closed.held, array: true, codes: codesOf(closed) });
        return;
      }
      const renames = closed.renames.length > 0 ? closed.renames : undefined;
      const value: CodeValue = { level: 0, items: closed.statements ? undefined : closed.held, returns: closed.last?.literals, defaults: closed.defaults, renames, block: true };
      // `<Client apiKey={dev ? "..." : env} />`.
      const given = isOperator(last) && last.op === "=" ? frame.items.at(-2) : undefined;
      if (isValue(given) && given.level > 0) hide(value.returns, given.level);
      // `variable "db_password" { default = "..." }`.
      if (isValue(last) && last.direct && last.named) hide(value.defaults, last.named);
      pushValue(value);
    };
    const close = (open: string, at: number): void => {
      if (openCount[open] === 0) {
        finish("line");
        return;
      }
      while (frame.open !== open) {
        if (frame.open === "`") {
          // A bracket in a template's text never gets here; this is the end of a text cut inside one.
          frames.pop();
          openCount["`"]!--;
          frame = frames.at(-1)!;
          continue;
        }
        closeFrame(at);
      }
      closeFrame(at);
    };

    // A template's text from `at`, to a substitution, its end or the end of the reading.
    const template = (at: number): number => {
      let p = at;
      const piece = (end: number): void => {
        if (end > at) {
          frame.pieces = joinLiterals(frame.pieces, { from: at, to: end, kind: "text", seen: 0 });
          inner(at, end);
        }
      };
      for (; p < to; p++) {
        const c = text[p]!;
        if (c === "\\") p++;
        else if (c === "\n") crossed = true;
        else if (c === "`") {
          piece(p);
          const closed = frame;
          frames.pop();
          openCount["`"]!--;
          frame = frames.at(-1)!;
          const last = lastItem();
          if (isValue(last) && !last.direct && !frame.broke && /[\w$]/.test(text[closed.openedAt - 1] ?? "")) frame.items.pop();
          const { pieces } = closed;
          if (closed.substituted > 0) pushValue({ level: closed.substituted });
          else if (pieces !== undefined && "kind" in pieces && !closed.holed) pushValue(literal(pieces.from, pieces.to, "text"));
          else pushValue({ level: 0, literals: closed.holed ? partialLiterals(pieces) : pieces, joinedNames: closed.names });
          return p + 1;
        } else if (c === "$" && text[p + 1] === "{") {
          piece(p);
          frame.holed = true;
          openFrame("{", p + 1);
          return p + 2;
        }
      }
      piece(to);
      return to;
    };
    const quoted = (at: number, slashes: number): number | undefined => {
      const quote = text[at + slashes]!;
      const start = at + slashes + 1;
      if (slashes === 0 && text.startsWith(quote.repeat(2), start)) {
        const end = next(quote.repeat(3), start + 2);
        if (end < to) {
          pushValue(literal(start + 2, end, "text"));
          inner(start + 2, end);
          return end + 3;
        }
      }
      const line = next("\n", start);
      const closer = "\\".repeat(slashes) + quote;
      let end = next(closer, start);
      if (slashes === 0) {
        // A quote behind an odd run of backslashes does not close.
        for (;;) {
          let run = 0;
          while (end < line && text[end - 1 - run] === "\\" && end - 1 - run >= start) run++;
          if (run % 2 === 0) break;
          end = next(closer, end + 1);
        }
      }
      if (end >= line) {
        // No closing quote: the line was cut, where a value is due; anything else is an apostrophe.
        const last = lastItem();
        const due = isOperator(last) && (FALLBACK_OPERATORS.has(last.op) || EQUALITY_OPERATORS.has(last.op) || /^[?:=+]$/.test(last.op)) || last === undefined && frame.open === "(";
        if (!due || line === start) return undefined;
        pushValue(literal(start, line, "text"));
        return line;
      }
      pushValue(literal(start, end, "text"));
      inner(start, end);
      return end + closer.length;
    };

    const word = (at: number): number => {
      CODE_IDENTIFIER.lastIndex = at;
      const name = CODE_IDENTIFIER.exec(text)![0];
      let end = at + name.length;
      const after = text[end];
      if ((after === '"' || after === "'") && RAW_STRING_PREFIX.test(name)) return end;
      if (after === "'" && /\w/.test(text[end + 1] ?? "")) end++; // an apostrophe inside a word
      const last = lastItem();
      const before = frame.items.at(-2);
      // `a.b` and `a->b`; `a . b` joins two texts in PHP and `x -> b` is an arrow.
      if (isOperator(last) && MEMBER_OPERATORS.has(last.op) && !/\s/.test(text[at - 1]!)) {
        frame.broke = false;
        frame.items.pop();
        const receiver = isValue(before) ? (frame.items.pop() as CodeValue) : undefined;
        let level = levelOf(name);
        // `passwordInput.value`; a parser's `nextToken.value` is an ordinary word more often than a credential.
        if (level === 0 && receiver !== undefined && receiver.level > 0 && VALUE_MEMBER.test(name)) level = /token$/i.test(receiver.last ?? "") ? 1 : receiver.level;
        if (level === 0 && receiver?.name === "secrets") level = 2;
        frame.items.push({ level, last: name, receiver: receiver ?? NO_VALUE });
        return end;
      }
      if (name === "in" && isKeyword(last) && last.word === "not" && isValue(before)) frame.items.pop();
      if (name === "not" && isOperator(last) && last.op === "is") return end;
      if (name === "default" && isKeyword(last) && last.word === "export") return end;
      if ((WORD_OPERATORS.has(name) || name === "is" && QUOTE_AHEAD.test(text.slice(end, end + 12))) && isValue(lastItem()) && !frame.broke) {
        pushOperator(name);
        return end;
      }
      // Swift's `guard secret == "..." else {`; `guard` is an ordinary name elsewhere.
      if (CODE_KEYWORDS.has(name) || name === "guard" && /^[^\S\n]+[\w"(!]/.test(text.slice(end, end + 8))) {
        settle();
        frame.items.push({ word: name });
        return end;
      }
      let called = name;
      if (text[end] === "?" && text[end + 1] === "(" && /^(?:include|eql|equal|member)$/.test(name)) {
        called = `${name}?`;
        end++;
      }
      const alias = bindings.get(name)?.at(-1)?.level ?? 0;
      pushValue({ level: Math.max(levelOf(name), alias) as NameLevel, name, last: called });
      return end;
    };

    let at = 0;
    while (at < to) {
      if (frame.open === "`") {
        at = template(at);
        continue;
      }
      const c = text[at]!;
      if (c === "\n") {
        const last = lastItem();
        if (isOperator(last)) last.lineEnds = true;
        if (frame.open !== "(" && frame.open !== "[") frame.broke = frame.items.length > 0;
        at++;
      } else if (c === " " || c === "\t" || c === "\r") {
        CODE_BLANKS.lastIndex = at;
        CODE_BLANKS.test(text);
        at = Math.max(at + 1, CODE_BLANKS.lastIndex);
      } else if (c === HARD_BREAK) {
        // Another file or hunk: no bracket crosses it, and its constants stay known.
        while (frames.length > 1) {
          finish("line");
          frames.pop();
          frame = frames.at(-1)!;
        }
        finish("line");
        for (const kind of Object.keys(openCount)) openCount[kind] = 0;
        frame.switchOn = 0;
        at++;
      } else if (c === "(" || c === "[" || c === "{") {
        // A bracket on a new line opens no call or index of the line before.
        if (frame.broke && c !== "{") settle();
        const glued = c === "[" && at > 0 && /[\w$)\]?.]/.test(text[at - 1]!);
        if (c === "[" || c === "(") {
          const last = lastItem();
          if (isOperator(last) && last.op === "?.") frame.items.pop();
          // `get<string>("...")`: the type arguments say nothing of the value.
          if (c === "(" && isOperator(last) && last.op === ">" && text[at - 1] === ">") {
            const opened = typeArgumentsAt(frame.items);
            if (opened > 0 && isValue(frame.items[opened - 1])) frame.items.length = opened;
          }
        }
        openFrame(c, at);
        frame.glued = glued;
        at++;
      } else if (c === ")") {
        close("(", at);
        at++;
      } else if (c === "]") {
        close("[", at);
        at++;
      } else if (c === "}") {
        close("{", at);
        at++;
      } else if (c === "," || c === ";") {
        finish(c);
        at++;
      } else if (c === "`") {
        const end = next("`", at + 1);
        const line = next("\n", at + 1);
        if (end >= to || end - at > TEMPLATE_SPAN || lineTemplates && end > line) {
          at++;
          continue;
        }
        openFrame("`", at);
        at++;
      } else if (c === '"' || c === "'") {
        at = quoted(at, 0) ?? at + 1;
      } else if (c === "\\") {
        let slashes = 1;
        while (text[at + slashes] === "\\") slashes++;
        const after = text[at + slashes];
        if (after === '"' || after === "'") at = quoted(at, slashes) ?? at + slashes + 1;
        else if (after === "n" || after === "r") {
          if (frame.open !== "(" && frame.open !== "[") frame.broke = frame.items.length > 0;
          at += slashes + 1;
        } else at += slashes + (after === "t" ? 1 : 0);
      } else if (c === "/" && text[at + 1] === "/" && text[at - 1] !== ":" || c === "#" && /[\s!]/.test(text[at + 1] ?? " ") && (at === 0 || /\s/.test(text[at - 1]!))) {
        const start = at + (c === "#" ? 1 : 2);
        // A mark inside a comment only parts its text, so the rest of a line is read however many marks it holds.
        if (comment) {
          finish("line");
          at = start;
          continue;
        }
        // The lines of one comment are one text: code commented out keeps its line breaks.
        const mark = text.slice(at, start);
        let end = next("\n", at);
        let body = text.slice(start, end);
        while (end < to) {
          let line = end + 1;
          while (text[line] === " " || text[line] === "\t") line++;
          if (!text.startsWith(mark, line)) break;
          const from = line + mark.length;
          const close = next("\n", line);
          // An empty comment line ends a paragraph: what stands on its two sides is not one expression.
          if (text.slice(from, close).trim() === "") break;
          end = close;
          body += `\n${" ".repeat(from - start - body.length - 1)}${text.slice(from, end)}`;
        }
        inner(start, end, true, body);
        at = end;
      } else if (c === "/" && text[at + 1] === "*") {
        const end = next("*/", at + 2);
        if (end >= to) at += 2;
        else {
          inner(at + 2, end, true);
          at = end + 2;
        }
      } else if (c === "/" && !isValue(lastItem()) && (CODE_REGEX.lastIndex = at, CODE_REGEX.test(text))) {
        const end = CODE_REGEX.lastIndex;
        pushValue({ ...literal(at, end, "regex"), direct: false });
        at = end;
      } else if (c >= "0" && c <= "9") {
        CODE_NUMBER.lastIndex = at;
        CODE_NUMBER.test(text);
        const end = CODE_NUMBER.lastIndex;
        pushValue(literal(at, end, "number"));
        at = end;
      } else {
        CODE_IDENTIFIER.lastIndex = at;
        if (CODE_IDENTIFIER.test(text)) {
          at = word(at);
          continue;
        }
        CODE_OPERATOR.lastIndex = at;
        const op = CODE_OPERATOR.exec(text)?.[0];
        if (op === undefined) {
          at++;
          continue;
        }
        // `secret!` in TypeScript, `i++`, and a decorator or a stray backslash say nothing about the value.
        const postfix = op === "!" && isValue(lastItem()) && /[\w$)\]]/.test(text[at - 1] ?? "");
        // `<string>process.env.SECRET`: a cast in front of a value, where no value stands before the `<`.
        if (op === ">" && isValue(lastItem()) && /[\w$(]/.test(text[at + 1] ?? "")) {
          const opened = typeArgumentsAt(frame.items);
          if (opened >= 0 && !isValue(frame.items[opened - 1]) && frame.items.slice(opened + 1).every((item) => isValue(item) && !item.direct || isOperator(item) && /^[|.&]$/.test(item.op))) {
            frame.items.length = opened;
            at++;
            continue;
          }
        }
        if (!postfix && op !== "++" && op !== "--" && op !== "\\" && op !== "#" && op !== "...") pushOperator(op === "?:" && !/\s/.test(text[at - 1] ?? "") ? ":" : op);
        at += op.length;
      }
    }
    while (frames.length > 1) {
      if (frame.open !== "`") finish("line");
      frames.pop();
      frame = frames.at(-1)!;
    }
    finish("line");
    // A constant declared after its use, or in a later file of the same diff.
    for (const [name, level] of unresolved) {
      const binding = bindings.get(name)?.[0];
      if (binding !== undefined) wantBinding(binding, level);
    }
    return crossed && !lineTemplates;
  };
  return { read, levelOf };
}

function wideValueRanges(text: string): [number, number][] {
  const tied = sqlText.read ? [] : codeLiteralRanges(text, wideNameStrength);
  if (!/[=:＝：(<>-]/.test(text)) return sqlValueRanges(text).concat(tied);
  const ranges: [number, number][] = [];
  const add = (start: number, end: number): number => {
    if (end > start && !holdsMarker(text.slice(start, end))) ranges.push([start, end]);
    return end;
  };
  // Each loop below moves forward, so it gets its own searches.
  let next = forwardSearch(text);
  const lineEndAt = (at: number): number => next("\n", at);
  // A quoted value at `at`, its quote escaped by any run of backslashes (`\\"` in a JSON string inside a JSON string), or a
  // template literal read as main reads one. Its inside runs to the closing quote or, with none, to the line's end.
  const quotedAt = (at: number): { start: number; end: number; resume: number } | undefined => {
    let p = at;
    if (STRING_PREFIX.test(text[p] ?? "")) {
      let q = p + 1;
      while (text[q] === "\\") q++;
      if (/["'`]/.test(text[q] ?? "")) p++;
    }
    let slashes = 0;
    while (text[p + slashes] === "\\") slashes++;
    const quote = text[p + slashes];
    if (quote !== '"' && quote !== "'" && quote !== "`") return undefined;
    const from = p + slashes + 1;
    const eol = lineEndAt(from);
    const closer = "\\".repeat(slashes) + quote;
    let close = next(closer, from);
    while (slashes === 0 && close < eol && text[close - 1] === "\\") close = next(closer, close + 1);
    if (close > eol) close = eol;
    if (quote === "`") {
      if (close >= eol || close === from) return undefined;
      TEMPLATE_END.lastIndex = close + 1;
      if (!TEMPLATE_END.test(text)) return undefined;
      const content = text.slice(from, close);
      if (content.length <= TEMPLATE_LIMIT && !/[A-Za-z0-9]/.test(content.replace(/\$\{[^}]*\}/g, ""))) return undefined;
    }
    return { start: from, end: close, resume: close < eol ? close + closer.length : close };
  };
  // `+ "tail"` and the other connectors after a value: every literal joined to it is part of it.
  const chained = (from: number): number => {
    let at = from;
    for (;;) {
      CONNECTOR.lastIndex = at;
      const connector = CONNECTOR.exec(text);
      const joined = connector ? quotedAt(at + connector[0].length) : undefined;
      if (joined === undefined) return at;
      add(joined.start, joined.end);
      if (joined.resume <= at) return at;
      at = joined.resume;
    }
  };
  // Past every wrapper in front of a value: `await`, `new`, a cast, a converting call, an empty string joined on. Whether
  // one was passed: a bare token behind a call is the call's argument, code more often than a value.
  const pastWrappers = (from: number): { at: number; wrapped: boolean } => {
    let at = from;
    let wrapped = false;
    for (;;) {
      WRAPPER.lastIndex = at;
      const match = WRAPPER.exec(text);
      if (match === null || WRAPPER.lastIndex <= at) break;
      const call = match[1];
      if (call !== undefined && !WRAPPING_CALLS.has(call.split(".").at(-1)!.toLowerCase())) break;
      at = WRAPPER.lastIndex;
      wrapped = true;
    }
    while (text[at] === " " || text[at] === "\t") at++;
    return { at, wrapped };
  };
  // A bare token that is provably code: main's reading, less a sigil or a lambda's body that holds a digit or a symbol.
  const bareIsCode = (token: string, end: number, arrow: boolean): boolean =>
    token.includes("(") || /^(?:[{[<(]|\$[{(])/.test(token) || PROPERTY_PATH.test(token) && !/\d/.test(token) || CODE_KEYWORD.test(token)
    || SIGIL_VARIABLE.test(token) && !/\d/.test(token) || arrow && /^[A-Za-z_]+$/.test(token)
    || /^[A-Za-z_]+$/.test(token) && OPERATOR_WORD_AHEAD.test(text.slice(end, end + 16));
  // The start of the line `at` is on; `at` never decreases between calls within one loop.
  let lineCursor = 0;
  let lineStart = 0;
  const lineStartOf = (at: number): number => {
    if (at < lineCursor) {
      lineCursor = 0;
      lineStart = 0;
    }
    for (; lineCursor < at; lineCursor++) if (text[lineCursor] === "\n") lineStart = lineCursor + 1;
    return lineStart;
  };
  // Where the run of value characters at `at` ends. A run ends where any start inside it ends, so a run is read once
  // however many heads start inside it (`pwd=pwd=...`, `x -p.-p.-p...`).
  let bareRunStart = 0;
  let bareRunEnd = 0;
  const bareRunEndAt = (at: number): number | undefined => {
    if (at >= bareRunStart && at < bareRunEnd) return bareRunEnd;
    BARE_VALUE.lastIndex = at;
    if (BARE_VALUE.exec(text) === null) return undefined;
    bareRunStart = at;
    bareRunEnd = BARE_VALUE.lastIndex;
    return bareRunEnd;
  };
  const indentAt = (start: number, limit: number): number => {
    let at = start;
    while (at < limit && (text[at] === " " || text[at] === "\t")) at++;
    return at - start;
  };

  WIDE_HEAD.lastIndex = 0;
  for (let match = WIDE_HEAD.exec(text); match; match = WIDE_HEAD.exec(text)) {
    const [, key, closers, operator] = match as unknown as [string, string, string, string];
    const headEnd = match.index + match[0].length;
    const strength = wideNameStrength(key);
    if (strength === undefined) continue;
    let op = operator;
    let at = headEnd;
    // `name: Type = value`: the annotation is passed and the `=` is the operator.
    if (/^[:：]$/.test(op)) {
      TYPE_RUN.lastIndex = at;
      TYPE_RUN.exec(text);
      const stop = TYPE_RUN.lastIndex;
      if (stop > at && text[stop] === "=" && !/[=>]/.test(text[stop + 1] ?? "")) {
        op = "=";
        at = stop + 1;
        while (text[at] === " " || text[at] === "\t") at++;
      }
    }
    // A value on the next line: the operator ends its line (`passphrase:` then the value indented below it). A value read
    // there is a value, not a type.
    if (text[at] === "\n" || (text[at] === "\r" && text[at + 1] === "\n")) {
      const nextLine = at + (text[at] === "\r" ? 2 : 1);
      const first = nextLine + indentAt(nextLine, text.length);
      if (first >= lineEndAt(nextLine)) continue;
      at = first;
      if (/^[:：]$/.test(op)) op = "=";
    }
    const colon = /^[:：]$/.test(op);
    const arrow = op.endsWith(">") && closers === "" && text[match.index - 1] !== ":";
    const { at: valueStart, wrapped } = pastWrappers(at);
    // A shell's `$'...'` or `$"..."` and a C# `@"..."`: the value is the quoted string with its sigil and quotes, hidden whole.
    const sigilled = /[$@]/.test(text[valueStart] ?? "") && /["']/.test(text[valueStart + 1] ?? "");
    const quoted = quotedAt(valueStart + (sigilled ? 1 : 0));
    if (quoted !== undefined && sigilled) {
      add(valueStart, Math.min(quoted.resume, lineEndAt(valueStart)));
      WIDE_HEAD.lastIndex = Math.max(headEnd, chained(quoted.resume));
      continue;
    }
    if (quoted !== undefined) {
      const value = text.slice(quoted.start, quoted.end);
      // What follows a quote that closes a string (`"token=" + tok`, `'token:', link.token`): no value starts so.
      if (/^[^\S\n]*[,;)\]}+]/.test(value)) continue;
      // A value right after a name the passes above read as it stands (`dbPassword`, `token`), as short as they leave, is left
      // to them.
      if (valueStart === headEnd && /^[:=]{1,2}$/.test(op) &&!/[\]}]/.test(closers) && MAIN_WORD_AT_END.test(key.slice(-64)) && value.length < MIN_BARE_SECRET) continue;
      // An interface label keyed by a compound name (`"newPassword": "New Password"`) stays as the passes above leave it.
      if (colon && CREDENTIAL_WORD_ANYWHERE.test(key) && /\s/.test(value) && PROSE_VALUE.test(value)) continue;
      add(quoted.start, quoted.end);
      WIDE_HEAD.lastIndex = Math.max(headEnd, chained(quoted.resume));
      continue;
    }
    if (wrapped) continue;
    // A YAML block scalar: the lines indented below the key are the value.
    if (/^[|>][-+]?[^\S\n]*(?:\n|$)/.test(text.slice(valueStart, valueStart + 8))) {
      const keyLine = lineStartOf(match.index);
      const indent = indentAt(keyLine, match.index);
      let line = lineEndAt(valueStart) + 1;
      while (line < text.length) {
        const end = lineEndAt(line);
        const own = indentAt(line, end);
        if (end > line + own && own <= indent) break;
        add(line + own, end);
        line = end + 1;
      }
      WIDE_HEAD.lastIndex = Math.max(headEnd, line);
      continue;
    }
    // A run of value characters ends where any start inside it ends, so it is read once (`pwd=pwd=pwd=...`); a run longer
    // than any name or path a check below reads is hidden whole, and the heads inside it are passed.
    const end = bareRunEndAt(valueStart);
    if (end === undefined) continue;
    if (end - valueStart > LONG_BARE_RUN) {
      WIDE_HEAD.lastIndex = Math.max(headEnd, add(valueStart, end));
      continue;
    }
    const token = text.slice(valueStart, end);
    // A key on the next line (`nested:`) or a list marker is not the value.
    if (token.startsWith("[REDACTED") || /:$/.test(token) || /^[-*#]$/.test(token) || bareIsCode(token, end, arrow)) continue;
    const sigil = /^[$@!]/.test(token);
    if (/^[:=]{1,2}$/.test(op) && !/[\]}]/.test(closers) && MAIN_WORD_AT_END.test(key.slice(-64)) && !sigil) continue;
    // After a colon a bare token is as likely a type: it is read behind a sigil, as a long mixed run, after a header name
    // (`X-Api-Key: ...`), and, holding a digit or a symbol, after a name only this pass reads (`db_password_2: ...`).
    const header = key.includes("-");
    const colonValue = sigil || (token.length >= 12 && /\d/.test(token) && /[A-Za-z]/.test(token))
      || ((header || credentialNameStrength(key) === undefined) && /[^A-Za-z-]/.test(token)) || (header && (strength === "strong" || token.length >= 16));
    if (colon && !colonValue) continue;
    if (strength === "weak" && (!/[^A-Za-z-]/.test(token) || /^[/~.]/.test(token))) continue;
    WIDE_HEAD.lastIndex = Math.max(headEnd, chained(add(valueStart, end)));
  }

  // A heredoc opened on a line that names a credential: its body, line by line, to its terminator line. With no terminator
  // line, or anything but a clean rest after its tag, it is not read as one, as main reads it. Terminators are found through
  // one index of the lines.
  let terminators: Map<string, number[]> | undefined;
  const terminatorAfter = (tag: string, after: number): number | undefined => {
    if (terminators === undefined) {
      terminators = new Map();
      for (let line = 0; line <= text.length;) {
        const end = text.indexOf("\n", line);
        const stop = end < 0 ? text.length : end;
        const trimmed = text.slice(line, stop).trim();
        if (/^[A-Za-z_][\w-]*$/.test(trimmed)) {
          const starts = terminators.get(trimmed);
          if (starts === undefined) terminators.set(trimmed, [line]);
          else starts.push(line);
        }
        if (end < 0) break;
        line = end + 1;
      }
    }
    const starts = terminators.get(tag) ?? [];
    let low = 0;
    let high = starts.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (starts[mid]! > after) high = mid;
      else low = mid + 1;
    }
    return starts[low];
  };
  const hinted = new Map<number, boolean>();
  next = forwardSearch(text);
  lineCursor = 0;
  lineStart = 0;
  HEREDOC_HEAD.lastIndex = 0;
  for (let match = HEREDOC_HEAD.exec(text); match; match = HEREDOC_HEAD.exec(text)) {
    const start = lineStartOf(match.index);
    const headLineEnd = lineEndAt(match.index);
    if (!hinted.has(start)) hinted.set(start, HEREDOC_LINE_HINT.test(text.slice(start, headLineEnd).replace(HEREDOC_OPENERS, " ")));
    if (!hinted.get(start)) continue;
    HEREDOC_LINE_REST.lastIndex = match.index + match[0].length;
    if (!HEREDOC_LINE_REST.test(text)) continue;
    const terminator = terminatorAfter(match[3] ?? match[4] ?? match[5]!, headLineEnd);
    if (terminator === undefined) continue;
    let line = headLineEnd + 1;
    while (line < terminator) {
      const end = Math.min(lineEndAt(line), text.length);
      add(line + indentAt(line, end), end);
      line = end + 1;
    }
    HEREDOC_HEAD.lastIndex = Math.max(match.index + match[0].length, Math.min(line, text.length));
  }

  // `.set("passphrase", value)`: a credential-named key and a bare second argument that is not provably code.
  next = forwardSearch(text);
  KEYED_SETTER_HEAD.lastIndex = 0;
  for (let match = KEYED_SETTER_HEAD.exec(text); match; match = KEYED_SETTER_HEAD.exec(text)) {
    if (wideNameStrength(match[2]!) === undefined) continue;
    const at = match.index + match[0].length;
    const quoted = quotedAt(at);
    if (quoted !== undefined) {
      add(quoted.start, quoted.end);
      KEYED_SETTER_HEAD.lastIndex = Math.max(at, quoted.resume);
      continue;
    }
    const end = bareRunEndAt(at);
    if (end === undefined) continue;
    const bare = text.slice(at, end);
    if (bare.includes("(") || /^[{[<(]/.test(bare) || CODE_KEYWORD.test(bare)) continue;
    KEYED_SETTER_HEAD.lastIndex = add(at, end);
  }

  // A login or connect call: every quoted argument after the first, up to the call's closing parenthesis on its line.
  next = forwardSearch(text);
  POSITIONAL_CALL_HEAD.lastIndex = 0;
  for (let match = POSITIONAL_CALL_HEAD.exec(text); match; match = POSITIONAL_CALL_HEAD.exec(text)) {
    if (!nameWords(match[1]!.split(".").at(-1)!).some((word) => POSITIONAL_CALL_WORDS.has(word))) continue;
    const eol = lineEndAt(match.index);
    let depth = 0;
    let argument = 0;
    let at = match.index + match[0].length;
    while (at < eol) {
      const c = text[at]!;
      if (depth === 0 && c === ")") break;
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (depth === 0 && c === ",") argument++;
      // A run of backslashes is read once: a quote after it opens an escaped value, anything else is passed with the run.
      let past = at;
      while (text[past] === "\\") past++;
      const quoted = c === '"' || c === "'" || c === "`" || past > at && /["'`]/.test(text[past] ?? "") ? quotedAt(at) : undefined;
      if (quoted !== undefined) {
        if (argument >= 1 && depth === 0) add(quoted.start, quoted.end);
        at = Math.max(at + 1, quoted.resume);
        continue;
      }
      at = Math.max(at + 1, past);
    }
    POSITIONAL_CALL_HEAD.lastIndex = Math.max(match.index + match[0].length, at);
  }

  // A long flag that names a credential but is not in main's list (`--secret-key`, `--aws-secret-access-key`).
  next = forwardSearch(text);
  WIDE_LONG_FLAG_HEAD.lastIndex = 0;
  for (let match = WIDE_LONG_FLAG_HEAD.exec(text); match; match = WIDE_LONG_FLAG_HEAD.exec(text)) {
    if (wideNameStrength(match[1]!) === undefined) continue;
    const at = match.index + match[0].length;
    const quoted = quotedAt(at);
    if (quoted !== undefined) {
      add(quoted.start, quoted.end);
      WIDE_LONG_FLAG_HEAD.lastIndex = Math.max(at, quoted.resume);
      continue;
    }
    if (text[at] === "-") continue;
    const end = bareRunEndAt(at);
    if (end === undefined) continue;
    const token = text.slice(at, end);
    if (token.length >= 8 && (/[^A-Za-z]/.test(token) || /[a-z][A-Z]/.test(token))) WIDE_LONG_FLAG_HEAD.lastIndex = add(at, end);
  }

  // `-p`: hidden whatever the command when its value looks like a password, and whatever its shape when attached after
  // mysql's command name, read back to the last `|`, `;`, `&` or line break that is not inside quotes.
  next = forwardSearch(text);
  let scanned = 0;
  let quote = "";
  let commandFrom = 0;
  let mysqlSeen = false;
  let testedTo = 0;
  WIDE_SHORT_FLAG_HEAD.lastIndex = 0;
  for (let match = WIDE_SHORT_FLAG_HEAD.exec(text); match; match = WIDE_SHORT_FLAG_HEAD.exec(text)) {
    for (; scanned < match.index; scanned++) {
      const c = text[scanned]!;
      if (c === "\n") {
        quote = "";
        commandFrom = scanned + 1;
        mysqlSeen = false;
      } else if (quote !== "") {
        if (c === quote && text[scanned - 1] !== "\\") quote = "";
      } else if (c === '"' || c === "'") {
        quote = c;
      } else if (c === "|" || c === ";" || c === "&") {
        commandFrom = scanned + 1;
        mysqlSeen = false;
      }
    }
    // The command words read since the last flag, with a word's length before them, so each character is read about once.
    mysqlSeen ||= /\b(?:mysql|mysqldump|mysqladmin|mariadb)\b/.test(text.slice(Math.max(commandFrom, testedTo - 12), match.index));
    testedTo = match.index;
    const attached = text[match.index + 2] !== " " && text[match.index + 2] !== "\t";
    let at = match.index + 2;
    while (text[at] === " " || text[at] === "\t") at++;
    const quoted = quotedAt(at);
    const start = quoted?.start ?? at;
    const end = quoted?.end ?? bareRunEndAt(at) ?? at;
    const token = text.slice(start, end);
    // A port or a port mapping (`-p 3306:3306`), read only on a token that short, so a long run is not read from each head in it.
    if (token === "" || token.length <= 64 && /^\d{1,5}(?::\d{1,5})*$/.test(token)) continue;
    const mysql = attached && mysqlSeen;
    // Whatever the command, only a flag of its own (a blank or the line's start before it), not `-p` inside a path.
    const flag = match.index === 0 || /\s/.test(text[match.index - 1]!);
    if (mysql || (flag && passwordLike(token))) WIDE_SHORT_FLAG_HEAD.lastIndex = Math.max(match.index + 2, add(start, end));
  }
  return ranges.concat(sqlValueRanges(text), dottedPass.read ? dottedPasswdRanges(text) : [], argumentPass.read ? shellArgumentRanges(text) : [], tied);
}

// GitLab #3849: a credential as SQL spells it: a typed declaration (`v_secret constant text := '...'`), a comparison with a
// column, a JSON key or a setting that is named like a credential, in the spelling a migration uses and the one Postgres
// returns from pg_policies (casts, brackets, `= ANY (ARRAY[...])`), with the value on either side; a role password written
// as an E or U& string or with a doubled quote; the key argument of crypt, hmac, pgp_sym_* and the vault calls; an
// Authorization scheme beside or joined to its value; a row of a keys table; a Slack incoming-webhook address; and a
// spaced name (`api key: ...`) in a comment. Read with the ranges above, so they only add to what is hidden.
//
// Every loop moves forward and resumes past what it read, a literal ends at its closing quote or its line's end, and the
// searches for either are shared (forwardSearch), so the pass is linear in the text. A dollar-quoted value whose tag does
// not close within SQL_TAG_WINDOW characters is hidden to its line's end. The two walks that count places (the arguments of
// a keyed call, the values of a row) read comments, arrays, quoted names and literals over line breaks through one step
// (tokenAt); a literal whose place is in doubt is hidden.
const SQL_HINT = /'|\$|hooks\.slack\.com|--|\/\*/;
const SQL_TAG_WINDOW = 4_096;
const SQL_LITERAL_OPEN = /(?:([eE])|[uU]&|[nN])?'|\$(?:[A-Za-z_]\w{0,62})?\$/y;
const SQL_CAST = String.raw`\s*::\s*[A-Za-z_][\w.]*(?:\s+varying)?(?:\(\d+\))?(?:\[\])?`;
const SQL_CASTS = new RegExp(`(?:${SQL_CAST})*`, "y");
const SQL_SHORT_LITERAL = /'[^'\n]{0,64}'/y;
// The closing brackets and casts after an operand, and the default of a `coalesce(token, 'none')`: a short literal or a name.
const SQL_TAIL = new RegExp(String.raw`(?:\s*\)|${SQL_CAST}|\s*,\s*(?:'[^'\n]{0,64}'|[\w.$"]{1,64})(?:${SQL_CAST})?(?=\s*[),]))*`, "y");
const SQL_CLOSERS = new RegExp(String.raw`(?:\s*[)\]]|${SQL_CAST})*`, "y");
const SQL_CONVERTERS = "lower|upper|trim|btrim|md5|sha256|sha512|digest|encode|decode|convert_to|cast|coalesce|nullif|quote_literal|to_jsonb";
const SQL_WRAPPERS = new RegExp(String.raw`(?:\s*(?:(?:[A-Za-z_]\w*\.)?(?:${SQL_CONVERTERS})\s*)?\()*\s*`, "iy");
const SQL_WRAPPER_BEFORE = new RegExp(String.raw`(?<![\w$])(?:${SQL_CONVERTERS})\s*$`, "i");
// Both sides are read with the same operators.
const SQL_OPERATOR = String.raw`(?:=(?![=>~])|<>|!=(?!=)|is\s+(?:not\s+)?distinct\s+from\b|(?:not\s+)?in\s*(?=\())\s*`;
const SQL_COMPARISON = new RegExp(String.raw`\s*${SQL_OPERATOR}`, "iy");
const SQL_LIST_OPEN = /(?:(?:any|all|some)\b\s*)?[\s(]*(?:array\s*\[)?/iy;
const SQL_NAME = /(?<![\w$])([A-Za-z_][\w$]*)"?/g;
const SQL_NAME_HINT = /pass|pwd|secret|token|key/i;
const SQL_DECLARATION = /\s+(?:constant\s+)?(?:text|varchar|character\s+varying|char|citext|name|bytea|uuid|jsonb?|[A-Za-z_][\w.]*%type)(?:\s*\(\s*\d+\s*\))?(?:\[\])?(?:\s+collate\s+"?\w+"?)?(?:\s+not\s+null)?\s*(?::=|=|default\b)\s*/iy;
const SQL_ROLE_BEFORE = /\b(?:role|user|with|encrypted|login)\b[^;]*$/i;
const SQL_KEY = /(?:->>?|#>>?)\s*'([^'\n]{1,128})'|(?<![\w$])current_setting\s*\(\s*'([^'\n]{1,128})'(?:\s*::\s*\w+)?(?:\s*,\s*(?:true|false))?\s*\)/gi;
const SQL_KEY_AT = new RegExp(SQL_KEY.source, "iy");
const SQL_HEADER_NAME = /(?:^|[-_.])(?:auth|key|signature|passcode|otp|pin)$/i;
// A blank run has one reading: a second one starts only behind a closing bracket.
const SQL_REVERSED = new RegExp(String.raw`'(?:${SQL_CAST})*\s*((?:\)(?:${SQL_CAST})*\s*)*)${SQL_OPERATOR}`, "gi");
// The most elements read of a list a value on the left is compared with; a longer list counts as holding a credential.
const SQL_LIST_MAX = 64;
const SQL_OPERAND = /(?:"?[A-Za-z_][\w$]*"?\s*\.\s*)*"?([A-Za-z_][\w$]*)"?(?![\w$]|\s*\()/y;
const SQL_KEYED_CALL = /(?<![\w$])(?:crypt|hmac|pgp_sym_(?:en|de)crypt(?:_bytea)?|create_secret|update_secret)\s*(?=\()/gi;
// The function whose key argument every argument of such a call is part of.
const SQL_JOINING_CALL = /^(?:concat|concat_ws|coalesce|nullif|format)$/i;
const SQL_WORD = /[A-Za-z_][\w$]*\s*/y;
const SQL_QUOTED_NAME = /"[^"\n]{1,128}"\s*/y;
const SQL_INSERT = /(?<![\w$])insert\s+into\s+(?:"?[\w$]+"?\s*\.\s*)?"?([\w$]+)"?(?:\s+as\s+"?[\w$]+"?)?\s*/gi;
const SQL_OVERRIDING = /overriding\s+\w+\s+value\b/iy;
const SQL_VALUES = /values\b/iy;
// How many marks of nested block comments are followed before a comment counts as never closing.
const SQL_COMMENT_MARKS = 32;
const SQL_KEYS_TABLE = /(?:keys|secrets|tokens|credentials|passwords|_(?:key|secret|token|credential))$/i;
const SQL_KEYS_COLUMN = /(?:^|_)(?:key|value|hash|token|secret|credential)$/i;
const SQL_SCHEME = /'(?:basic|bearer)\s+(?:'|(?!realm=)(?=([^\s']{8,}))\1(?='))/gi;
const SQL_AUTHORIZATION_PAIR = /'(?:proxy-)?authorization'(?:\s*::\s*\w+)?\s*,/gi;
const SQL_JOIN = /\s*\|\|\s*/y;
const SQL_LIST_JOIN = /\s*(?:\|\||,)\s*/y;
const SQL_COMMENT = /\n|--|\/\*|\*\/|(?<![\w-])(?:api|access|secret|signing|private|encryption|webhook|service(?:[ _]role)?|anon|admin|auth)[ \t]+key[ \t]*(?:[:=]|is\b)[ \t]*/gi;
const SQL_COMMENT_VALUE = /["'`]?((?:(?!\*\/)[^\s"'`])+)/y;
const SLACK_WEBHOOK = /hooks\.slack\.com\/(?:services|workflows|triggers)\/([^\s"'`<>)\],;]+)/gi;
// The argument that is the key, counted from 0.
const sqlKeyArgument = (fn: string): number => (/^(?:crypt|create_secret)$/i.test(fn) ? 0 : 1);

function sqlValueRanges(text: string): [number, number][] {
  if (!SQL_HINT.test(text)) return [];
  const ranges: [number, number][] = [];
  let next = forwardSearch(text);
  const named = (name: string): boolean => wideNameStrength(name.slice(-64)) !== undefined;
  // Where a sticky expression that starts at `at` ends, or undefined when it does not match there.
  const past = (pattern: RegExp, at: number): number | undefined => {
    pattern.lastIndex = at;
    return pattern.test(text) ? pattern.lastIndex : undefined;
  };
  // `sure` is a place only a credential stands in; elsewhere a word of up to seven letters (`'none'`, `'expired'`) stays.
  const add = (start: number, end: number, sure: boolean): void => {
    const value = text.slice(start, end);
    const scheme = /^(?:basic|bearer)\s+/i.exec(value)?.[0].length ?? 0;
    if (value.startsWith(MARKER, scheme) || !/[^\s"']/.test(value.slice(scheme)) || !sure && /^[A-Za-z _-]{0,7}$/.test(value)) return;
    ranges.push([start + scheme, end]);
  };
  // `lines` follows a literal over line breaks, SQL_TAG_WINDOW characters past its start at most; one whose end is not found reads to its
  // line's end and is not `closed`.
  const literalAt = (at: number, lines = false): { start: number; end: number; resume: number; closed: boolean } | undefined => {
    SQL_LITERAL_OPEN.lastIndex = at;
    const open = SQL_LITERAL_OPEN.exec(text);
    if (open === null) return undefined;
    const start = at + open[0].length;
    const eol = next("\n", start);
    const limit = lines ? Math.max(eol, Math.min(text.length, start + SQL_TAG_WINDOW)) : eol;
    if (open[0].endsWith("$")) {
      const found = text.slice(start, Math.min(limit, start + SQL_TAG_WINDOW)).indexOf(open[0]);
      return found < 0 ? { start, end: eol, resume: eol, closed: false } : { start, end: start + found, resume: start + found + open[0].length, closed: true };
    }
    for (let close = next("'", start); close < limit; close = next("'", close + 1)) {
      let slashes = 0;
      if (open[1] !== undefined) while (text[close - 1 - slashes] === "\\" && close - slashes > start) slashes++;
      if (slashes % 2 === 1) continue;
      if (text[close + 1] !== "'") return { start, end: close, resume: close + 1, closed: true };
      close++;
    }
    return { start, end: eol, resume: eol, closed: false };
  };
  // Past the comment that starts at `at`, `at` itself where none does, undefined where a block comment has no end.
  const pastComment = (at: number): number | undefined => {
    if (text.startsWith("--", at)) return next("\n", at);
    if (!text.startsWith("/*", at)) return at;
    let from = at + 2;
    for (let depth = 1, marks = 0; marks < SQL_COMMENT_MARKS; marks++) {
      const close = next("*/", from);
      if (close === text.length) return undefined;
      const open = next("/*", from);
      depth += open < close ? 1 : -1;
      from = Math.min(open, close) + 2;
      if (depth === 0) return from;
    }
    return undefined;
  };
  // Past blanks and comments. The last run is kept, so a head inside a run's first comment does not read the rest again.
  let run = { from: -1, to: -1 };
  const pastBlank = (at: number): number => {
    let end = past(/\s*/y, at)!;
    let from = -1;
    for (let comment = pastComment(end); comment !== undefined && comment > end; comment = pastComment(end)) {
      if (comment >= run.from && comment <= run.to) {
        end = run.to;
        break;
      }
      if (from < 0) from = comment;
      end = past(/\s*/y, comment)!;
    }
    if (from >= 0) run = { from, to: end };
    return end;
  };
  // One token of a walk that counts places (a row, a call's arguments): a comment, a literal, a quoted name, a word with its
  // blanks, or one character. `lost`, from where the count is in doubt: a literal or a comment had no end. Which
  // quote opens and which closes is not known there either, so a literal then reads from the first quote to its line's end.
  const tokenAt = (at: number, lost: boolean): { end: number; lost: boolean; literal?: { start: number; end: number }; word?: string } => {
    const c = text[at]!;
    if (c === "-" || c === "/" && !lost) {
      const comment = pastComment(at);
      if (comment === undefined) return { end: at + 2, lost: true };
      if (comment > at) return { end: comment, lost };
    }
    const literal = /['$eEuUnN]/.test(c) ? literalAt(at, !lost) : undefined;
    if (literal !== undefined && (lost || !literal.closed)) {
      const eol = next("\n", literal.start);
      return { end: Math.max(at + 1, eol), lost: true, literal: { start: literal.start, end: eol } };
    }
    if (literal !== undefined) return { end: literal.resume, lost, literal };
    const name = past(SQL_QUOTED_NAME, at) ?? past(SQL_WORD, at);
    return name === undefined ? { end: at + 1, lost } : { end: name, lost, word: text.slice(at, name).trim() };
  };
  // The literal at `at`, behind any bracket or converting call, and the ones joined to it (`||`, and `,` in a list).
  const hideLiterals = (at: number, list = false, sure = false): number => {
    let end = at;
    for (let from = list ? pastBlank(at) : at; ;) {
      const literal = literalAt(past(SQL_WRAPPERS, from)!);
      if (literal === undefined) return end;
      add(literal.start, literal.end, sure);
      end = past(SQL_CASTS, literal.resume)!;
      const joined = past(list ? SQL_LIST_JOIN : SQL_JOIN, pastBlank(end));
      if (joined === undefined) return end;
      from = pastBlank(joined);
    }
  };
  // What follows a credential-named operand: its closing brackets and casts, a comparison, the value. Returns where it read to.
  const comparedAfter = (at: number): number => {
    const tail = past(SQL_TAIL, at)!;
    const operator = past(SQL_COMPARISON, tail);
    if (operator === undefined) return tail;
    // `'token=' + value`: the quote closes a string that ends in the name, as the quoted passes read it.
    if (text.startsWith("='", at) && /^\s*(?:[,;)\]}]|\+\s|\|\|)/.test(text.slice(at + 2, at + 66))) return operator;
    const values = past(SQL_LIST_OPEN, operator)!;
    return hideLiterals(values, /[[(]\s*$/.test(text.slice(operator, values).slice(-8)) || /in\s*$/i.test(text.slice(tail, operator).slice(-8)));
  };
  // A JSON key or a setting: `at` is where it starts. A header is named by its last word too (`x-cron-key`).
  const keyNamed = (name: string, at: number, setting: boolean): boolean => {
    const last = name.replace(/\}$/, "").split(",").at(-1)!;
    return named(last) || /(?:^|[-_.])authorization$/i.test(last)
      || SQL_HEADER_NAME.test(last) && (setting || /^x-/i.test(last) || text.slice(Math.max(0, at - 160), at).includes("request.header"));
  };

  SQL_NAME.lastIndex = 0;
  for (let match = SQL_NAME.exec(text); match; match = SQL_NAME.exec(text)) {
    const name = match[1]!.slice(-64);
    if (!SQL_NAME_HINT.test(name) || !named(name)) continue;
    const end = match.index + match[0].length;
    const declared = past(SQL_DECLARATION, end);
    const spaced = past(/\s+/y, end);
    if (declared !== undefined) SQL_NAME.lastIndex = Math.max(end, hideLiterals(declared));
    else if (/^password$/i.test(name) && spaced !== undefined && literalAt(spaced) !== undefined) {
      SQL_NAME.lastIndex = Math.max(end, hideLiterals(spaced, false, SQL_ROLE_BEFORE.test(text.slice(Math.max(0, match.index - 80), match.index))));
    } else SQL_NAME.lastIndex = Math.max(end, comparedAfter(end));
  }

  next = forwardSearch(text);
  run = { from: -1, to: -1 };
  SQL_KEY.lastIndex = 0;
  for (let match = SQL_KEY.exec(text); match; match = SQL_KEY.exec(text)) {
    const end = match.index + match[0].length;
    if (keyNamed(match[1] ?? match[2]!, match.index, match[2] !== undefined)) SQL_KEY.lastIndex = Math.max(end, comparedAfter(end));
  }

  // `'...' = token`: the head is the closing quote; the literal's start is read back, never past the previous head's end.
  // The operand is one name, key or setting, or the elements of a list or a call (`any (array[token, invite_token])`,
  // `coalesce(token, '')`) until one is named like a credential.
  const credentialOperand = (at: number): boolean => {
    let credential = false;
    let end: number;
    const readKey = (from: number): boolean => {
      SQL_KEY_AT.lastIndex = from;
      const key = SQL_KEY_AT.exec(text);
      if (key === null) return false;
      credential = keyNamed(key[1] ?? key[2]!, from, key[2] !== undefined);
      end = SQL_KEY_AT.lastIndex;
      return true;
    };
    let depth = 0;
    let from = at;
    for (let element = 0; element < SQL_LIST_MAX; element++) {
      const start = past(SQL_WRAPPERS, element === 0 ? past(SQL_LIST_OPEN, from)! : from)!;
      end = start;
      if (!readKey(start)) {
        SQL_OPERAND.lastIndex = start;
        const column = SQL_OPERAND.exec(text);
        credential = column !== null && named(column[1]!);
        end = column === null ? past(/auth\.jwt\(\)/iy, start) ?? past(SQL_SHORT_LITERAL, start) ?? start : SQL_OPERAND.lastIndex;
      }
      // A JSON key read from the operand names it instead (`headers ->> 'x-api-key'`).
      while (readKey(past(/\s*/y, past(SQL_CLOSERS, end)!)!));
      if (credential) return true;
      end = past(SQL_CLOSERS, end)!;
      for (const c of text.slice(from, end)) depth += c === "(" || c === "[" ? 1 : c === ")" || c === "]" ? -1 : 0;
      const following = past(/\s*,\s*/y, end);
      if (following === undefined || depth <= 0) return false;
      from = following;
    }
    return true;
  };
  let floor = 0;
  SQL_REVERSED.lastIndex = 0;
  for (let match = SQL_REVERSED.exec(text); match; match = SQL_REVERSED.exec(text)) {
    const from = floor;
    floor = match.index + 1;
    let open = match.index - 1;
    for (; open >= from && text[open] !== "\n"; open--) {
      if (text[open] !== "'") continue;
      if (open - 1 >= from && text[open - 1] === "'") open--;
      else break;
    }
    if (open < from || text[open] !== "'" || !credentialOperand(match.index + match[0].length)) continue;
    // A JSON key (`->> 'x-api-key'`) or a call's argument (`current_setting('app.token')`) is a name, not the value.
    let before = text.slice(Math.max(0, open - 64), open).replace(/(?<!\w)(?:[eEnN]|[uU]&)$/, "");
    let closers = match[1]!.replace(/\(\d+\)/g, "").split(")").length - 1;
    for (; closers > 0 && before.endsWith("("); closers--) before = before.slice(0, -1).replace(SQL_WRAPPER_BEFORE, "");
    if (closers > 0 || /[\w$]$|>\s*$/.test(before)) continue;
    add(open + 1, match.index, false);
  }

  // The key argument of a call, read through nested calls in one walk to the call's closing bracket or a `;`. Where the
  // place of an argument is in doubt (tokenAt's `lost`, or arguments given by name), every literal from there on is hidden.
  next = forwardSearch(text);
  run = { from: -1, to: -1 };
  SQL_KEYED_CALL.lastIndex = 0;
  for (let match = SQL_KEYED_CALL.exec(text); match; match = SQL_KEYED_CALL.exec(text)) {
    const calls: { key: number; argument: number; inKey: boolean; joins: boolean }[] = [];
    // Whether the walk stands on the key: in the key argument of a keyed call, or first in a call that stands there, or
    // anywhere in an array or a call that joins its arguments there. The argument of current_setting is a name.
    const onKey = (): boolean => {
      const call = calls.at(-1);
      return call !== undefined && (call.argument === call.key || call.inKey && (call.joins || call.argument === 0));
    };
    let fn = match[0].trim();
    let at = match.index + match[0].length;
    let lost = false;
    let byName = false;
    do {
      const c = text[at]!;
      const token = tokenAt(at, lost);
      lost = token.lost;
      if (token.literal !== undefined) {
        if (lost || byName || onKey()) add(token.literal.start, token.literal.end, true);
      } else if (c === "(") {
        SQL_KEYED_CALL.lastIndex = 0;
        calls.push({ key: SQL_KEYED_CALL.test(`${fn}(`) ? sqlKeyArgument(fn) : -1, argument: 0, inKey: !/^current_setting$/i.test(fn) && onKey(), joins: SQL_JOINING_CALL.test(fn) });
      } else if (c === "[") calls.push({ key: -1, argument: 0, inKey: onKey(), joins: true });
      else if (c === ")" || c === "]") calls.pop();
      else if (c === ",") calls.at(-1)!.argument++;
      else if (text.startsWith("=>", at) || text.startsWith(":=", at)) byName = true;
      fn = token.word?.slice(-64) ?? "";
      at = token.end;
    } while (calls.length > 0 && at < text.length && text[at] !== ";");
    SQL_KEYED_CALL.lastIndex = at;
  }

  // A row of values: the column's name decides, and with no column list every value of a keys table is read as the key. A row
  // that does not come out as long as the column list was misread, so every literal in it is hidden.
  next = forwardSearch(text);
  run = { from: -1, to: -1 };
  SQL_INSERT.lastIndex = 0;
  for (let match = SQL_INSERT.exec(text); match; match = SQL_INSERT.exec(text)) {
    let resume = match.index + match[0].length;
    const keys = SQL_KEYS_TABLE.test(match[1]!.slice(-64));
    const holdsKey = (column: string): boolean => named(column) || keys && SQL_KEYS_COLUMN.test(column.slice(-64));
    let at = pastBlank(resume);
    let columns: string[] | undefined;
    let columnsLost = false;
    if (text[at] === "(") {
      columns = [""];
      for (at++; at < text.length && text[at] !== ")" && text[at] !== "(";) {
        const token = tokenAt(at, columnsLost);
        columnsLost = token.lost;
        if (token.word !== undefined) columns[columns.length - 1] = token.word.replaceAll('"', "");
        else if (text[at] === ",") columns.push("");
        // Text behind a comment is read once: another head can stand in the comment.
        else if (token.end > at + 1) resume = token.end;
        at = token.end;
      }
      if (text[at] !== ")") {
        SQL_INSERT.lastIndex = resume;
        continue;
      }
      at++;
    }
    if (columns === undefined ? keys : columns.some(holdsKey)) {
      at = pastBlank(at);
      at = past(SQL_VALUES, pastBlank(past(SQL_OVERRIDING, at) ?? at)) ?? text.length;
      for (let row = pastBlank(at); text[row] === "(";) {
        const literals: { start: number; end: number; column: number }[] = [];
        let depth = 0;
        let column = 0;
        let lost = false;
        at = row;
        do {
          const c = text[at]!;
          const token = tokenAt(at, lost);
          lost = token.lost;
          if (token.literal !== undefined) literals.push({ ...token.literal, column });
          else if (c === "(" || c === "[") depth++;
          else if (c === ")" || c === "]") depth--;
          else if (c === "," && depth === 1) column++;
          at = token.end;
        } while (depth > 0 && at < text.length && text[at] !== ";");
        const placed = !columnsLost && !lost && depth === 0 && column + 1 === columns?.length;
        for (const literal of literals) if (!placed || holdsKey(columns![literal.column]!)) add(literal.start, literal.end, false);
        resume = at;
        const following = pastBlank(at);
        row = text[following] === "," ? pastBlank(following + 1) : text.length;
      }
    }
    SQL_INSERT.lastIndex = resume;
  }

  next = forwardSearch(text);
  run = { from: -1, to: -1 };
  SQL_SCHEME.lastIndex = 0;
  for (let match = SQL_SCHEME.exec(text); match; match = SQL_SCHEME.exec(text)) {
    const end = match.index + match[0].length;
    if (match[1] === undefined) {
      const joined = past(SQL_JOIN, past(SQL_CASTS, end)!);
      if (joined !== undefined) SQL_SCHEME.lastIndex = Math.max(end, hideLiterals(joined));
    } else if (/[^A-Za-z-]/.test(match[1])) add(end - match[1].length, end, false);
  }
  next = forwardSearch(text);
  run = { from: -1, to: -1 };
  for (const match of text.matchAll(SQL_AUTHORIZATION_PAIR)) hideLiterals(match.index + match[0].length);

  let line = false;
  let block = false;
  for (const match of text.matchAll(SQL_COMMENT)) {
    if (match[0] === "\n") line = false;
    else if (match[0] === "--") line = true;
    else if (match[0] === "/*") block = true;
    else if (match[0] === "*/") block = false;
    else if (line || block) {
      SQL_COMMENT_VALUE.lastIndex = match.index + match[0].length;
      const value = SQL_COMMENT_VALUE.exec(text)?.[1];
      // A sentence about a key (`-- api key: rotated monthly`) stays; a value holds a digit or a symbol, or is all the line says.
      if (value === undefined) continue;
      const end = SQL_COMMENT_VALUE.lastIndex;
      const alone = value.length >= MIN_BARE_SECRET && /^[^\S\n]*(?:\n|\*\/|$)/.test(text.slice(end, end + 64));
      if (alone || value.length >= 6 && /[^A-Za-z_.,;()-]/.test(value)) add(end - value.length, end, false);
    }
  }
  for (const match of text.matchAll(SLACK_WEBHOOK)) add(match.index + match[0].length - match[1]!.length, match.index + match[0].length, false);
  return ranges;
}
// GitLab #2100: a bare value assigned to a dotted key that ends in `passwd` or `pwd` (`db.passwd=...`, `a.b.pwd: ...`,
// `db[0].passwd=...`, `-Ddb.passwd=...`). credentialValueHidden does not take the word after a `.` or `/`, so a shell error
// that names a file (`cat: /etc/passwd: Permission denied`) stays readable. A quoted value is read here too, to its closing
// quote or the line's end: the pass above leaves words after a colon (`a.pwd: "correct horse battery"`), a triple-quoted
// value and one that starts as the text after a closed string does (`+`, `,`, `)`). A bare value is read as that rule reads
// one: to the next blank or quote, 8 or more characters, with a digit or a symbol, and an
// absolute path after `pwd` is the working directory. Code assigns to such a key far more often than to a bare word, so a
// reference to a variable (`${DB_PASSWD}`) and, after a blank, a property path or a call stay readable. The ranges join
// wideValueRanges', so they only add to what the other rules hide. A key is read once, from its start, and a value holds
// no later key unless it is hidden and passed, so the pass is linear.
const DOTTED_HEAD = /(?<![\w.-])(?=([\w.-]+))\1(?:\\*["'`]\]?)?[^\S\n]*(?::?=(?![=>])|:(?![:=]))([^\S\n]*(?:\n[^\S\n]+)?)/g;
const DOTTED_PASSWD_KEY = /\.(?!oldpwd$)[\w-]*(?:passwd|pwd)$/i;
const VARIABLE_REFERENCE = /^(?:\$[A-Z_]+|\$\{[\w.]+\}|\$\([\w./-]*\)?|\{\{[\w.]+\}\}|<[A-Za-z_-]+>)[,;)\]}]*$/;
const CODE_REFERENCE = /^(?:[$@][A-Za-z_]+|[A-Za-z_$]+(?=[[(.?:-]))(?:(?:\??\.|->|::)[A-Za-z_$]+|\[[\w$]*\]?)*(?:\([\w$.,&*[\]()>-]*)?$/;
// A run rewrites its folders after redaction, some in another process, and a folder's name can hold a blank: hidden up to that
// blank, the names after it would print. Where relativizeRunPaths can find a folder in a value is the same place as here (its
// PATH_BEFORE). When more text follows on the line, a value that is itself a path (two names or more, or a placeholder the
// rewrite left) is left as it is, and one that only holds such a place is hidden to the end of its line.
const FOLDER_PLACE = /(?<![\w.~/\\-])(?:~?\/|[A-Za-z]:\\)/;
const PATH_VALUE = /^[([{<`]?(?:~\/|file:\/\/\/|\/[^\s/"']+\/|[A-Za-z]:\\[^\s\\"']+\\|<(?:target|harvey|tmp)>)/;
// A label of another credential inside a hidden value stays readable: text redacted twice is hidden after it the second time.
// The word alone is kept, with the dot before it, and the blank or quote its key follows: without one the two markers read as
// one value, which takes the label. A dotted `passwd` or `pwd` keeps its last name from the dot on, so it stays a dotted key.
const LABEL_INSIDE = /(?:[./][A-Za-z_-]{0,24}(?:passwd|pwd)|[./]?(?:bearer|token|api[_-]?key|password|(?<!(?:[./][\w-]{0,64}|[A-Za-z0-9]))(?:passwd|pwd)|secret|passphrase))(?:\\*["'`]\]?)?[^\S\n]{0,8}(?:=>|:?=|:)[^\S\n]{0,8}(?:\\*["'`]){0,3}/gi;
const KEY_BREAK = /[\s"'](?=[\w.()[\]{}<,;:&|-]{0,64}$)/;
// The longest triple-quoted value read over several lines.
const TRIPLE_QUOTED_MAX = 4_096;
function dottedPasswdRanges(text: string): [number, number][] {
  const ranges: [number, number][] = [];
  if (!/passwd|pwd/i.test(text)) return ranges;
  // Past `quotesFrom`, where a stretch covers more than its own value, the quotes stay as well: one opens or closes a string.
  const hide = (from: number, to: number, quotesFrom = to): void => {
    const put = (start: number, end: number): void => {
      let next = start;
      for (let i = Math.max(start, quotesFrom); i < end; i++) {
        if (text[i] !== '"' && text[i] !== "'") continue;
        if (i > next) ranges.push([next, i]);
        next = i + 1;
      }
      if (end > next) ranges.push([next, end]);
    };
    let at = from;
    // A label can reach past the value: its own closing quote ended it.
    for (const label of text.slice(from, to + 32).matchAll(LABEL_INSIDE)) {
      if (from + label.index >= to) break;
      const lead = Math.max(at, from + label.index - 65);
      const gap = KEY_BREAK.exec(text.slice(lead, from + label.index));
      if (gap !== null) {
        put(at, lead + gap.index);
        at = lead + gap.index + 1;
      }
      put(at, from + label.index);
      at = from + label.index + label[0].length;
    }
    put(at, to);
  };
  // The end of the line's text, or of its part before the ` | ` that joins the lines of a child's output. `at` never decreases,
  // so a part is read once.
  let partEnd = -1;
  let shownEnd = -1;
  const lineEnd = (at: number): number => {
    if (at > partEnd) {
      const newline = text.indexOf("\n", at);
      const line = text.slice(at, newline < 0 ? text.length : newline);
      const bar = line.indexOf(" | ");
      const part = bar < 0 ? line : line.slice(0, bar);
      partEnd = at + part.length;
      shownEnd = at + part.trimEnd().length;
    }
    return Math.max(at, shownEnd);
  };
  const run = /[^\s"']{8,}/y;
  const tripled = /(\\{0,16}["'])\1\1((?:(?!\1\1\1)[^\n]){8,})/y;
  const plain = /(["'])((?:(?!\1)[^\n\\]|\\[^\n]){8,})/y;
  const escaped = /(\\{1,16}["'])((?:(?!\1)[^\n]){8,})/y;
  // Whether the quote at `at` closes a string opened before it on its line (`log('a.passwd:', x)`): an odd number of quotes of
  // its kind, as deeply escaped, stand before it. An apostrophe inside a word is none. `at` never decreases, so each
  // character is read once.
  let scanned = 0;
  let open = new Set<string>();
  const closes = (at: number, kind: string): boolean => {
    for (let slashes = 0; scanned < at; scanned++) {
      const c = text[scanned]!;
      if (c === "\n") open = new Set();
      if (c === '"' || (c === "'" && !/^\w'\w$/.test(text.slice(Math.max(0, scanned - 1), scanned + 2)))) {
        const mark = "\\".repeat(Math.min(slashes, 17)) + c;
        if (!open.delete(mark)) open.add(mark);
      }
      slashes = c === "\\" ? slashes + 1 : 0;
    }
    return open.has(kind);
  };
  DOTTED_HEAD.lastIndex = 0;
  for (let match = DOTTED_HEAD.exec(text); match; match = DOTTED_HEAD.exec(text)) {
    const [, key, gap] = match as unknown as [string, string, string];
    if (!DOTTED_PASSWD_KEY.test(key)) continue;
    // A name with nothing in front of its dot is a hidden file's (`~/.passwd: ...`), unless an index or a call is (`db[0].passwd`).
    if (/^\.+[^.]*$/.test(key) && /^[\s/\\]?$/.test(text[match.index - 1] ?? "")) continue;
    const start = DOTTED_HEAD.lastIndex;
    if (text.startsWith("[REDACTED", start) || (/pwd$/i.test(key) && /[/~]/.test(text[start] ?? ""))) continue;
    const opener = /^\\{0,16}["']/.exec(text.slice(start, start + 17))?.[0];
    if (opener !== undefined) {
      // A triple-quoted value can stand on the lines after its opener, up to its close; one with no close nearby is read on its first line.
      const triple = opener.repeat(3);
      const body = start + triple.length;
      const close = text.startsWith(triple, start) ? text.slice(body, body + TRIPLE_QUOTED_MAX).indexOf(triple) : -1;
      if (close >= 8 && text.slice(body, body + close).includes("\n")) {
        for (const line of text.slice(body, body + close).matchAll(/[^\s][^\n]*/g)) hide(body + line.index, body + line.index + line[0].trimEnd().length, body);
        DOTTED_HEAD.lastIndex = body + close + triple.length;
        continue;
      }
      const quoted = [tripled, plain, escaped].find((pattern) => {
        pattern.lastIndex = start;
        return pattern.test(text);
      });
      if (quoted === undefined) continue;
      const end = quoted.lastIndex;
      const from = start + opener.length * (quoted === tripled ? 3 : 1);
      const lead = /^[^\S\n]{0,8}[,;)\]}+](?:([\s"'`])|$)?/.exec(text.slice(from, from + 10));
      if (quoted !== tripled && lead !== null && (lead[1] !== undefined || closes(start, opener))) continue;
      hide(from, end);
      DOTTED_HEAD.lastIndex = end;
      continue;
    }
    run.lastIndex = start;
    const value = run.exec(text)?.[0];
    if (value === undefined) continue;
    // After a blank the value can be the word of a sentence or a statement, with its punctuation.
    const word = gap === "" ? value : value.replace(/[.,;:)\]}]{1,8}$/, "");
    if (!/[^A-Za-z-]/.test(word) || VARIABLE_REFERENCE.test(value) || (gap !== "" && CODE_REFERENCE.test(word))) continue;
    // On the next line, another key is not this one's value; a run that base64 padding ends is.
    if (gap.includes("\n") && /^[\w.-]+[:=]/.test(value) && !(value.length % 4 === 0 && /^[\w-]+={1,2}$/.test(value))) continue;
    // The text ends at the line's end, or at a quote that closes the string the key stands in when punctuation follows it.
    let end = run.lastIndex;
    if (FOLDER_PLACE.test(value)) {
      const quote = /^["'][,;:)\]}]*/.exec(text.slice(end, end + 9))?.[0] ?? "";
      const more = lineEnd(end) > end + quote.length && !(quote.length > 1 && closes(end, /\\*$/.exec(value)![0].slice(-16) + quote[0]!));
      if (more && PATH_VALUE.test(value)) {
        DOTTED_HEAD.lastIndex = end;
        continue;
      }
      if (more) end = lineEnd(end);
    }
    hide(start, end, run.lastIndex);
    DOTTED_HEAD.lastIndex = end;
  }
  return ranges;
}
// GitLab #4073: two values of a command line that every rule above leaves readable, whole or in part.
// - A password a known client takes (`mysql -p "ab/cd"`, `docker login -u bob -p "ab/cd"`) and the password in a clone address
//   in quotes (`git clone "https://bob:ab/cd@host/r.git"`), when a slash makes it look like a path. The client must stand where
//   a command does, so its argument is data: `docker exec mysql sh -p "./bin/x.sh"` and `git clone -u "..."` name programs.
// - A quoted value of a password flag that runs over a line break. The rules above hide its first line; here it is hidden to its
//   closing mark, unless the command hands its arguments on as text (`eval`, `echo ... | sh`). A bare `-p` is read so only for a
//   known client: `node -p "..."` runs its value.
// A value that holds a command substitution is left as the rules above read it, and so is one of a command the text defines
// as a function or an alias. A value is at most ARGUMENT_MAX characters and its closing mark ends a shell word, so an open
// quote in a log takes nothing. Each walk resumes past what it read and the searches are shared, so the pass is linear.
const ARGUMENT_MAX = 4_096;
const CLIENT_HEAD = /(?<![\w.$=-])(?:(mysql(?:dump|admin|import|show|check|slap|pump)?|mariadb(?:-dump|-admin|-import)?|sshpass)|(?:docker|podman|nerdctl|buildah|skopeo|oc|cf|az)[ \t]+login|(git)(?:[ \t]+(?:-[cC][ \t]+[^\s"'`;|&()<>]+|--[\w-]+(?:=[^\s"'`;|&()<>]*)?)){0,8}[ \t]+clone)(?=[ \t\\])/g;
const FUNCTION_NAME = /(?<![\w.$-])(?:function[ \t]+([\w-]{1,64})|([\w-]{1,64})[ \t]*\([ \t]*\))/g;
const ALIAS_NAME = /(?<![\w.$-])([\w-]{1,64})=/g;
// Where a command starts: the text's or a statement's start, or a quote mark that opens a script, past assignments and prefixes.
const COMMAND_START = /(?:(?:^|[\n\r;|&({`!]|(?<![\w-])(?:then|do|else)(?![\w-]))[ \t]*|["'])(?:(?:[A-Za-z_]\w*=(?:"[^"\n]*"|'[^'\n]*'|[^\s"'`;|&()]*)|sudo|exec|env|time|nohup|command)[ \t]+)*(?:[\w.~/-]*\/)?$/;
const CONTAINER_EXEC = /(?:^|[\n\r;|&({`!"'])[ \t]*(?:sudo[ \t]+)?(?:docker|docker-compose|podman|nerdctl|kubectl|oc)[ \t](?:[^\n;|&()`"']*[ \t])?exec[ \t][^\n;|&()`]*$/;
const COMMAND_LOOK = 256;
const ARGUMENT_GAP = /(?:[ \t]|\\\r?\n)*/y;
// One argument on its line. A quote mark opens inside a word only behind a flag or `=`; any other closes the text around the command.
const ARGUMENT = /(?:--?[\w.-]*=?|[\w.-]+=)?(\\{0,8}["'])(?:(?!\1)(?:\\[^\n]|[^\n\\]))*\1|(?:[^\s"'`;|&()<>\\]|\\(?!\r?\n))+/y;
const CLIENT_VALUE_OPTION = /^(?:-[uhPDS]|--(?:user|host|port|socket|database|protocol))$/;
const CLONE_FLAG = /^(?:-[qvnls]+|--(?:quiet|verbose|progress|no-checkout|bare|mirror|local|no-hardlinks|shared|recursive|recurse-submodules|remote-submodules|single-branch|no-single-branch|no-tags|shallow-submodules|sparse|dissociate)|--[\w-]+=.*|--)$/;
const CLONE_VALUE_OPTION = /^(?:-[bjo]|--(?:branch|depth|jobs|origin|filter|shallow-since|shallow-exclude|reference|reference-if-able|separate-git-dir))$/;
const PASSWORD_FLAG = /(?<![\w-])(?:-p[ \t]*|--([A-Za-z][\w-]{0,64})(?:[ \t]+|=))/g;
// A command that joins its arguments into a text a shell can read.
const JOINS_ARGUMENTS = /(?:^|[\s/])(?:eval|echo|printf|ssh|su|set|watch|parallel|cross-env-shell)(?:\s|$)/;
const BARE_ENDS = /^["'`]?(?:[\s;|&)<>]|$)/; // a mark there closes the text around the command
const WORD_ENDS = /^(?:[\s;|&()<>"'`\\]|$)/;
const EXPANSIONS = /\$(?:\{\w+\}|\w+)/g;

// The install-script row takes these values with shellArguments itself: it hands redactSecrets one statement at a time, and
// a client's name read without the words before it (`echo $(date) mysql -p "a/;./x.sh" | sh`) can name no client.
const argumentPass: { read: boolean; script: string } = { read: true, script: "" };
export function readingScript<T>(script: string, read: () => T): T {
  const was = { ...argumentPass };
  Object.assign(argumentPass, { read: false, script });
  try {
    return read();
  } finally {
    Object.assign(argumentPass, was);
  }
}
// The same values line by line: a range covers no line break.
const shellArgumentRanges = (text: string): [number, number][] => shellArguments(text).flatMap(([start, end]) =>
  [...text.slice(start, end).matchAll(/[^\s][^\n]*/g)].map((line): [number, number] => [start + line.index, start + line.index + line[0].length]));
// The quote marks that close a text, those in a comment, which are none, and the escaped ones in double quotes. A mark inside a text in the other marks opens one
// of its own (`sh -c 'tool "a"'`), and a substitution starts afresh; an apostrophe in a word (`it's`) is no mark.
function readMarks(text: string): { closing: Set<number>; commented: Set<number>; escaped: Set<number> } {
  const [closing, commented, escaped] = [new Set<number>(), new Set<number>(), new Set<number>()];
  const open: string[] = [];
  const next = forwardSearch(text);
  let commentEnd = 0;
  for (const { 0: found, index } of text.matchAll(/\\[^]|\$\(|(?<![^\s;|&(])#|[)"'`]/g)) {
    if (index < commentEnd) {
      if (/["']$/.test(found)) commented.add(index + found.length - 1);
      continue;
    }
    if (open.length > 64) open.shift(); // each step looks through the open marks, so their number is bounded
    const mark = found === "\\'" && open.at(-1) === "'" ? "'" : found;
    if (mark === '\\"' && open.at(-1) === '"') escaped.add(index);
    if (mark === "$(") open.push(mark);
    else if (mark === ")") {
      if (open.at(-1) === "$(") open.pop();
    } else if (mark === "#") {
      if (open.length === 0 || open.at(-1) === "$(") commentEnd = next("\n", index);
    } else if (/^["'`]$/.test(mark) && !(mark === "'" && open.at(-1) !== "'" && /^\w'(?:s|t|re|ll|ve|d|m)\b/.test(text.slice(Math.max(0, index - 1), index + 4)))) {
      const opener = open.lastIndexOf(mark);
      if (opener > open.lastIndexOf("$(") && (mark === "`" || opener > open.lastIndexOf("`"))) {
        open.length = opener;
        closing.add(index + found.length - 1);
      } else open.push(mark);
    }
  }
  return { closing, commented, escaped };
}
export function shellArguments(text: string): [number, number][] {
  const values: [number, number][] = [];
  if (!/-p|--[A-Za-z]|clone/.test(text)) return values;
  let next = forwardSearch(text);
  const matchAt = (pattern: RegExp, at: number): RegExpExecArray | null => {
    pattern.lastIndex = at;
    return pattern.exec(text);
  };
  const script = argumentPass.script || text;
  const alias = script.search(/(?<![\w.$-])alias[ \t]/);
  const defined = new Set([...script.matchAll(FUNCTION_NAME), ...(alias < 0 ? "" : script.slice(alias)).matchAll(ALIAS_NAME)].map((name) => name[1] ?? name[2]!));
  // The text before `at`, its closed quoted texts taken out.
  const before = (at: number): string => text.slice(Math.max(0, at - COMMAND_LOOK), at).replace(/\\[^\n]|"(?:[^"\n\\]|\\[^\n])*"|'[^'"\n]*'/g, "Q");
  // An escaped mark opens a value only in a text in double quotes; anywhere else the shell reads it as a character.
  let marks: ReturnType<typeof readMarks> | undefined;
  const inDoubleQuotes = (at: number): boolean => (marks ??= readMarks(text)).escaped.has(at) && /"[^"'`(]*$/.test(before(at));
  const closesText = (at: number): boolean => (marks ??= readMarks(text)).closing.has(at);
  const inComment = (at: number): boolean => (marks ??= readMarks(text)).commented.has(at) || /(?:^|[\s;|&(])#[^\n]*$/.test(before(at));
  // The value between the mark at `at` and its closing mark, `from` where it starts.
  const quotedAt = (at: number, from?: number): { start: number; end: number } | undefined => {
    const closer = /^(?:["']|\\")/.exec(text.slice(at, at + 2))?.[0];
    if (closer === undefined || (closer === '\\"' ? !inDoubleQuotes(at) : closesText(at))) return undefined;
    const start = from ?? at + closer.length;
    let end = next(closer, start);
    while (closer === '"' && end < text.length && end - start <= ARGUMENT_MAX && text[end - 1] === "\\") end = next(closer, end + 1);
    if (end === text.length || end - start > ARGUMENT_MAX || !WORD_ENDS.test(text.slice(end + closer.length, end + closer.length + 1))) return undefined;
    if (inComment(at + closer.length - 1) && text.slice(start, end).includes("\n")) return undefined; // the lines after a comment are commands
    return { start, end };
  };
  const hide = (start: number, end: number): void => {
    const value = text.slice(start, end);
    if (!/`|\$\(/.test(value) && /[^\s\\"'/]/.test(value.replace(EXPANSIONS, "")) && !holdsMarker(value)) values.push([start, end]);
  };
  // The password in a clone address, from the login on. A port behind a host's name is none (`https://git.host:8443/a@b`).
  const hideLogin = (start: number, end: number): void => {
    const address = text.slice(start, end);
    const login = /^[a-z][a-z0-9+.-]{0,30}:\/\/(?=[^\s/?#@:]*:)/i.exec(address)?.[0].length ?? 0;
    const at = address.lastIndexOf("@");
    const password = address.slice(address.indexOf(":", login) + 1, at);
    const port = /^[^:]*[.$][^:]*:(?:\d{1,5}|\$\w+|\$\{\w+\})\//.test(address.slice(login)) && !/^[^/]*\./.test(address.slice(at));
    if (login > 0 && at > login && /[\s/]/.test(password) && !port) hide(start + login, start + at);
  };

  const taken = new Set<number>(); // where the `-p` of a known client stands
  CLIENT_HEAD.lastIndex = 0;
  for (let head = CLIENT_HEAD.exec(text); head; head = CLIENT_HEAD.exec(text)) {
    if (defined.has(/^[\w-]+/.exec(head[0])![0])) continue;
    const lead = (head.index > COMMAND_LOOK ? "x " : "") + text.slice(Math.max(0, head.index - COMMAND_LOOK), head.index);
    const commands = COMMAND_START.test(lead);
    if (!commands && (head[1] === undefined || !CONTAINER_EXEC.test(lead))) continue;
    const clone = head[2] !== undefined;
    const optionsOnly = !commands || head[1] === "sshpass"; // a word that is no option is another command, or its container
    let at = CLIENT_HEAD.lastIndex;
    for (let valued = false; ;) {
      const gap = matchAt(ARGUMENT_GAP, at)![0].length;
      if (gap === 0) break;
      at += gap;
      const own = /^\\?["']/.exec(text.slice(at, at + 2))?.[0].length ?? 0;
      if (!clone && !valued && text.startsWith("-p", at + own)) {
        taken.add(at + own);
        const from = own > 0 ? at + own + 2 : at + 2 + matchAt(ARGUMENT_GAP, at + 2)![0].length;
        const value = quotedAt(own > 0 ? at : from, own > 0 ? from : undefined);
        const bare = value === undefined && own === 0 ? matchAt(ARGUMENT, from) : null;
        // `echo "mysql -p a/b\n./x.sh" | sh`: a written escape can end the line, and a program can follow it.
        const escape = bare?.[0].search(/\\[A-Za-z0-9]/) ?? -1;
        const bareEnd = from + (escape < 0 ? bare?.[0].length ?? 0 : escape);
        const taking = value ?? (bare?.[1] === undefined && (escape >= 0 || BARE_ENDS.test(text.slice(bareEnd, bareEnd + 2))) ? { start: from, end: bareEnd } : undefined);
        if (taking !== undefined && text.slice(taking.start, taking.end).includes("/")) hide(taking.start, taking.end);
      } else if (clone && !valued && own > 0) {
        const address = quotedAt(at);
        if (address !== undefined) hideLogin(address.start, address.end);
        break;
      }
      const argument = matchAt(ARGUMENT, at)?.[0];
      if (argument === undefined) break;
      at += argument.length;
      const takes: boolean = !valued && (clone ? CLONE_VALUE_OPTION : CLIENT_VALUE_OPTION).test(argument);
      if (!valued && !takes && (clone ? !CLONE_FLAG.test(argument) : optionsOnly && !argument.startsWith("-"))) break;
      valued = takes;
    }
    CLIENT_HEAD.lastIndex = Math.max(CLIENT_HEAD.lastIndex, at);
  }

  next = forwardSearch(text);
  PASSWORD_FLAG.lastIndex = 0;
  for (let flag = PASSWORD_FLAG.exec(text); flag; flag = PASSWORD_FLAG.exec(text)) {
    if (flag[1] !== undefined && wideNameStrength(flag[1]) === undefined) continue;
    // The value in marks of its own, or the whole argument in marks (`"-pab"`, `"--pwd=ab"`).
    const from = PASSWORD_FLAG.lastIndex;
    const mark = /\\?["']$/.exec(text.slice(Math.max(0, flag.index - 2), flag.index))?.[0].length;
    const spaced = quotedAt(from);
    const own = spaced === undefined && mark !== undefined;
    const value = own ? quotedAt(flag.index - mark, from) : spaced;
    if (value === undefined || next("\n", value.start) >= value.end) continue;
    if (flag[1] === undefined && !taken.has(flag.index)) continue;
    const lead = before(flag.index - (own ? mark! : 0)).replace(/\$\([^()\n]*\)|`[^`\n]*`/g, "Q");
    const command = lead.slice(lead.search(/[^\n;|&()`"'{]*$/));
    // Quote marks paired wrongly above can take the command's name, and it can stand on the line before.
    const raw = text.slice(Math.max(0, flag.index - COMMAND_LOOK), flag.index).replace(/\\\r?\n/g, " ");
    if (JOINS_ARGUMENTS.test(command) || JOINS_ARGUMENTS.test(raw.slice(raw.search(/[^\n;|&()`"'{]*$/))) || (defined.size > 0 && command.split(/[^\w-]+/).some((word) => defined.has(word)))) continue;
    hide(value.start, value.end);
    PASSWORD_FLAG.lastIndex = Math.max(from, value.end);
  }
  return values;
}
const withCookies = (text: string): [number, number][] => wideValueRanges(text).concat(cookieHeaderRanges(text).ranges);

// GitLab #2554: the cookie values of a `Cookie:` or `Set-Cookie:` header, whatever the cookies are named (`session`, `sid`,
// `connect.sid`): every rule above needs a credential word in the name. A header is read as a line (`Cookie: a=b; c=d`), in
// a string (`-H "Cookie: a=b"`, a request quoted with `\r\n`) and as a key with a quoted value or a list of them
// (`"set-cookie": ["a=b; Path=/", "c=d"]`, `"Set-Cookie" => "a=b"`), and only where a `name=value` pair follows, so prose
// that names a cookie and code such as `cookie: string` stay readable. A cookie's name stays readable, and so does an
// attribute after the first pair whose value has that attribute's own shape; anything else up to the next `;` is hidden,
// spaces and commas included, because clients send values the grammar does not allow. The ranges join wideValueRanges',
// so they are hidden on top of what every other rule hides and no rule reads text they changed. They cover no line break.
// Text already redacted is read as the earlier pass left it: a value that is the marker ends there, and the words after it
// up to the next `name=` are what that pass showed (it can have taken the header's closing quote with the value).
//
// `resume` is a short header that reads the next line as this text would, set when the text ends inside a header (an open
// list, a line that can fold): the line redactor puts it in front of the next line, so it keeps no earlier text.
const COOKIE_HEAD = /(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))(?:set-)?cookie2?(\\*["'])?[^\S\n]*(?::|=>)[^\S\n]*/gi;
const COOKIE_OPENER = /[bBuU]?(\\*)(["'`])/y;
// The first cookie of a header: opaque text up to a `;` can stand before it. A bare header has no blank before the `=`,
// which a type annotation with a default (`cookie: string = x`) has.
const COOKIE_START = /(?:[\w.~%+/-]*;[^\S\n]*)*(?:[^\s=;,"'`\\<>(){}/?:]+|[^\s=;,"'`\\<>(){}/?]{1,256})=(?!>)/y;
const COOKIE_START_QUOTED = /(?:[\w.~%+/-]*;[^\S\n]*)*(?:[^\s=;,"'`\\<>(){}/?:]+|[^\s=;,"'`\\<>(){}/?]{1,256})[^\S\n]*=/y;
const COOKIE_PAIR = /(?:[^\s=;,"'`\\<>(){}/?:]+|[^\s=;,"'`\\<>(){}/?]{1,256})[^\S\n]*=[^\S\n]*/y;
// A flag or a fixed word ends where the word does (`HttpOnly.`, `Secure**`, `SameSite=Lax</code>`). A value of the cookie's own
// choosing also needs punctuation to stand at the end of the words (`Domain=a.example.`), since a cookie can have that name.
const COOKIE_ATTRIBUTE = /(?:(?:secure|httponly|partitioned|samesite(?:[^\S\n]*=[^\S\n]*(?:lax|strict|none))?|priority[^\S\n]*=[^\S\n]*(?:low|medium|high))(?![\w-]|[^\S\n]*=)|(?:max-age[^\S\n]*=[^\S\n]*-?\d{1,20}|domain[^\S\n]*=[^\S\n]*(?:localhost|\.?[a-z0-9-]+(?:\.[a-z0-9-]+)+)|path[^\S\n]*=[^\S\n]*\/[^\s;,"'`\\]*|expires[^\S\n]*=[^\S\n]*(?:0|-1|[a-z]{3,9}, \d{1,2}[ -][a-z]{3}[ -]\d{2,4} \d\d:\d\d:\d\d gmt))(?=[.:!|*/]{0,8}(?:[\s;,"'`\\)\]}<]|$)))/iy;
const COOKIE_ATTRIBUTES = new RegExp(`(?<![\\w-])${COOKIE_ATTRIBUTE.source}`, "gi");
const COOKIE_VALUE_STOP = /[;`]{1,2}(?=[\s"']|$)|\\{1,8}(?=["'])/y;
// 332-R2-1: punctuation after the marker belongs to a value only when more of one follows it: "[REDACTED]. Nothing was probed"
// is a hidden value and the sentence Harvey wrote after it, "[REDACTED].rest" is not.
const COOKIE_MARKER = /(?:(\\{0,8}["'])\[REDACTED\]\1|\[REDACTED\])(?![%+/~.-]*[\w=])/y;
// What a line folded after a value ending in one `=` starts with, when that `=` is where the value was cut and not its last character.
const COOKIE_FOLDED_PIECE = /[^\s;"'`]+[^\S\n]*(?:[;"'`\n]|$)/y;
// A line break written as an escape, where another header, the header block's end or the string's end follows it.
const ESCAPED_LINE_BREAK = /(?:\\+r)?\\+n(?=[A-Za-z0-9-]+:|\\|["'`]|\s*$)/y;
const FOLDED_HEADER = /[^\S\n]+[\w-]+:\s/y;
const COOKIE_QUOTE_DEPTH = 8;
interface CookieClose { quote: string; depth: number }
type CookieRead = "value" | "attribute" | "marker";
function cookieHeaderRanges(text: string): { ranges: [number, number][]; resume?: string } {
  const ranges: [number, number][] = [];
  let resume: string | undefined;
  if (!/cookie/i.test(text)) return { ranges };
  const next = forwardSearch(text);
  const matchAt = (pattern: RegExp, at: number): RegExpExecArray | null => {
    pattern.lastIndex = at;
    return pattern.exec(text);
  };
  const blank = (at: number): boolean => at < text.length && /[^\S\n]/.test(text[at]!);
  // Where the quote `close` names (behind at most its own number of backslashes) next stands, or the end of the line.
  const closeFrom = (from: number, end: number, close: CookieClose | undefined, breaks: boolean): number => {
    let at = from;
    while (at < end && text[at] !== "\n") {
      let run = at;
      while (text[run] === "\\") run++;
      if (close !== undefined && text[run] === close.quote && run - at <= close.depth) return at;
      if (run > at && breaks && matchAt(ESCAPED_LINE_BREAK, at)) return at;
      at = run > at && text[run] === "\n" ? run : run + 1;
    }
    return Math.min(at, end);
  };
  // Where a header read from `from` ends, found once for all the headers it holds (one can stop early and the next follow it).
  const ends = new Map<string, { from: number; at: number }>();
  const headerEnd = (from: number, close: CookieClose | undefined): number => {
    const key = close ? `${close.depth}${close.quote}` : "";
    const last = ends.get(key);
    if (last !== undefined && from >= last.from && from <= last.at) return last.at;
    const at = closeFrom(from, text.length, close, true);
    ends.set(key, { from, at });
    return at;
  };
  // Where a value's hidden text starts and ends, and where the text after it is read: a value written whole in quotes keeps them.
  const valueAt = (from: number, end: number): { from: number; to: number; resume: number } => {
    const opener = matchAt(COOKIE_OPENER, from);
    const depth = opener?.[1]!.length ?? 0;
    const inside = COOKIE_OPENER.lastIndex;
    const inner = opener !== null && opener[2] !== "`" && depth <= COOKIE_QUOTE_DEPTH ? closeFrom(inside, end, { quote: opener[2]!, depth }, false) : end;
    let to = Math.min(end, next(";", inner < end ? inner : from));
    const resume = to;
    while (to > from && /\s/.test(text[to - 1]!)) to--;
    return inner < end && /^\\*["']$/.test(text.slice(inner, Math.min(to, inner + COOKIE_QUOTE_DEPTH + 2))) ? { from: inside, to: inner, resume } : { from, to, resume };
  };
  // Hides the cookies between `from` and `end`, one line of a header, and says what was read last. The header ends early, at
  // `stopped`, where a child's joined output goes on after cookies an earlier pass hid (childOutputExcerpt's ` | `).
  let stopped = -1;
  // Whether the last pair read has nothing after its `=`.
  let emptyValue = false;
  const read = (from: number, end: number, first: boolean, before: CookieRead): CookieRead => {
    let at = from;
    let last = before;
    let start = first;
    let redacted = before === "marker";
    emptyValue = false;
    while (at < end) {
      if (redacted && text.startsWith(" | ", at)) { stopped = at; return last; }
      if (/[\s;,]/.test(text[at]!)) { at++; continue; }
      if (!start && matchAt(COOKIE_ATTRIBUTE, at) && COOKIE_ATTRIBUTE.lastIndex <= end) {
        at = COOKIE_ATTRIBUTE.lastIndex;
        last = "attribute";
        continue;
      }
      if (matchAt(COOKIE_PAIR, at) !== null && COOKIE_PAIR.lastIndex <= end) {
        const name = at;
        start = false;
        redacted = matchAt(COOKIE_MARKER, COOKIE_PAIR.lastIndex) !== null;
        if (redacted) {
          at = COOKIE_MARKER.lastIndex;
          last = "marker";
          continue;
        }
        const value = valueAt(COOKIE_PAIR.lastIndex, end);
        last = "value";
        at = Math.max(at + 1, value.resume);
        emptyValue = value.to <= value.from;
        // 332-S2-1: only `=` after the first `=` is the padding of a value written with no name, so the whole run is the value.
        if (/^=+(?!\S)/.test(text.slice(value.from, value.to))) {
          ranges.push([name, value.to]);
          continue;
        }
        if (value.to <= value.from || /^\$\{[^}"'`]*\}$/.test(text.slice(value.from, value.to))) continue;
        // Main's credential-word rule takes a `;`, a closing backtick or an escaped quote's backslashes with a value; taken here too for such a
        // name, a second pass finds nothing more to take.
        const extra = value.to === value.resume ? matchAt(COOKIE_VALUE_STOP, value.to)?.[0].length ?? 0 : 0;
        const taken = extra > 0 && mainCredentialRanges(`${text.slice(name, COOKIE_PAIR.lastIndex)}[REDACTED];`).length > 0;
        ranges.push([value.from, value.to + (taken ? extra : 0)]);
        continue;
      }
      if (last === "marker") {
        while (at < end && !/\s/.test(text[at]!)) at++;
        continue;
      }
      let to = Math.min(end, next(";", at));
      const resumeAt = to;
      // Words after an attribute (`HttpOnly. Add SameSite=Lax`) are prose unless another `name=value` is among them; with no attribute before them they are the rest of a value.
      const shown = (start && to < end) || (last === "attribute" && !text.slice(at, to).replace(COOKIE_ATTRIBUTES, "").includes("="));
      while (to > at && /\s/.test(text[to - 1]!)) to--;
      if (!shown) ranges.push([at, to]);
      at = Math.max(at + 1, resumeAt);
    }
    return last;
  };
  const lastLineEnd = (at: number): boolean => at >= text.length || (text[at] === "\n" && at === text.length - 1);
  // A header's text from `from`, and the lines folded under it: an indented line that starts with `;`, or one that starts with
  // a cookie or an attribute after a line that ends in `;`, `,` or `=`, or one after a line cut right after its `=`, unless it
  // is a header of its own. Any other indented line (a statement under a comment, a stack frame) is not the header's (332-R2-2).
  const readFolded = (from: number, close: CookieClose | undefined): number => {
    let at = from;
    let first = true;
    let state: CookieRead = "value";
    for (;;) {
      const end = headerEnd(at, close);
      stopped = -1;
      state = read(at, end, first, state);
      if (stopped >= 0) return stopped;
      if (end < text.length && text[end] !== "\n") return end;
      let tail = end;
      while (tail > at && /\s/.test(text[tail - 1]!)) tail--;
      const last = text[tail - 1]!;
      const open = /[;,=]/.test(last);
      const cut = last === "=" && state === "value";
      const padded = cut && !emptyValue && text[tail - 2] === "=";
      if (lastLineEnd(end)) {
        resume = `${close ? "\\".repeat(close.depth) + close.quote : ""}Set-Cookie: x=${cut && emptyValue ? "" : `${state === "marker" ? "[REDACTED]" : "y"}${state === "attribute" ? "; Secure" : ""}${padded ? "==" : cut ? "=" : open ? last.replace("=", ",") : ""}`}`;
        return end;
      }
      let line = end + 1;
      if (!blank(line) || matchAt(FOLDED_HEADER, line)) return end;
      while (blank(line)) line++;
      const valueGoesOn = cut && !padded && (emptyValue || matchAt(COOKIE_FOLDED_PIECE, line) !== null);
      if (!valueGoesOn && text[line] !== ";" && !(open && (matchAt(close ? COOKIE_START_QUOTED : COOKIE_START, line) || matchAt(COOKIE_ATTRIBUTE, line)))) return end;
      // A value cut right after its `=` goes on with the folded line's first piece.
      if (valueGoesOn && matchAt(COOKIE_MARKER, line)) {
        line = COOKIE_MARKER.lastIndex;
        state = "marker";
      } else if (valueGoesOn) {
        const value = valueAt(line, headerEnd(line, close));
        if (value.to > value.from) ranges.push([value.from, value.to]);
        line = value.resume;
      }
      first = false;
      at = line;
    }
  };
  // Whether `at` is inside a double-quoted string of its line; `at` never decreases between calls.
  let seen = 0;
  let inside = false;
  const insideString = (at: number): boolean => {
    for (; seen < at; seen++) {
      if (text[seen] === "\n") inside = false;
      else if (text[seen] === "\\" && text[seen + 1] !== "\n") seen++;
      else if (text[seen] === '"') inside = !inside;
    }
    return inside;
  };
  COOKIE_HEAD.lastIndex = 0;
  for (let head = COOKIE_HEAD.exec(text); head; head = COOKIE_HEAD.exec(text)) {
    let at = COOKIE_HEAD.lastIndex;
    const past = (to: number): void => { COOKIE_HEAD.lastIndex = Math.max(COOKIE_HEAD.lastIndex, to); };
    const list = text[at] === "[";
    if (list) at++;
    // The value can start on the next line: a list written one item a line, a long string, a folded header.
    if (list) while (at < text.length && /\s/.test(text[at]!)) at++;
    else if (text[at] === "\n" && blank(at + 1)) { at++; while (blank(at)) at++; }
    if (lastLineEnd(at)) { resume = list ? "Set-Cookie: [" : "Set-Cookie:"; continue; }
    let opener = matchAt(COOKIE_OPENER, at);
    if (opener !== null) {
      while (opener !== null) {
        const from = COOKIE_OPENER.lastIndex;
        const close = { quote: opener[2]!, depth: opener[1]!.length };
        const end = matchAt(COOKIE_START_QUOTED, from) ? readFolded(from, close) : headerEnd(from, close);
        past(end);
        opener = null;
        if (!list || end >= text.length || text[end] === "\n") break;
        at = end;
        while (text[at] === "\\") at++;
        at++;
        while (at < text.length && /[\s,]/.test(text[at]!)) at++;
        if (at >= text.length) resume = "Set-Cookie: [";
        else opener = matchAt(COOKIE_OPENER, at);
      }
      continue;
    }
    if (!matchAt(COOKIE_START, at)) continue;
    // A header written whole in quotes ends at that quote; one further into a double-quoted string, at the string's.
    const quote = head[1] === undefined ? /["'`]/.exec(text[head.index - 1] ?? "")?.[0] : undefined;
    let depth = 0;
    if (quote !== undefined) while (text[head.index - 2 - depth] === "\\") depth++;
    const close = quote !== undefined ? { quote, depth } : insideString(at) ? { quote: '"', depth: 0 } : undefined;
    past(readFolded(at, close));
  }
  return { ranges, resume };
}

// GitLab #2756, 31-S1-1: this change's ranges, read on the original text and hidden once on top of an output the rules
// before it rendered from that same text, never handed to a pass that reads text (a run a pass hides by value must still
// occur in the text it reads). Off where the quoted pass is off, as main's rules run there.
const wideRangesOn = (text: string): [number, number][] => (quotedPass.read ? withCookies(text) : []);
const withWideHidden = (rendered: string, text: string): string => withExtraHidden(rendered, text, wideRangesOn(text), true);

// GitLab #3849: what a credential word is compared with in SQL when it is not a value: a call that reads the session
// (`token = auth.uid()`), a column of the same kind (`i.token = invites.token`), a parameter or variable by its usual
// prefix (`token = p_invite_token`). Read only where the caller says the text is SQL (redactSecrets' `sql`): a log line or a
// properties file writes a password in the same shapes. `password = alice.smith` stays hidden even there unless `alice` is a
// table or alias the SQL before it names. Everything read is at most SQL_LOOK characters either side of the word; a longer run stays hidden.
const SQL_LOOK = 256;
const SQL_EQUALS = /^"?\s{0,64}=\s{0,64}$/;
const SQL_RUN = /[^\s"']{1,257}/y;
const SQL_RUN_END = String.raw`(?:\)|::[a-z_]+(?:\[\])?|[,;]|->>?$|#>>?$)*$`;
const SQL_SESSION_CALL = new RegExp(String.raw`^\(*(?:auth\.(?:uid|jwt|role|email)\(\)|current_setting\($|(?:current|session)_user|select$)` + SQL_RUN_END, "i");
const SQL_COLUMN = new RegExp(String.raw`^\(*(?:([a-z_]+\d?)\.)?([a-z_]+\d?)` + SQL_RUN_END);
// Postgres writes a cast after every key it returns (`->> 'api_key'::text)`): the type is not the key's value.
const SQL_KEY_CAST = /^'::(?:text|varchar|jsonb?|uuid|bytea|name)(?:\[\])?[),;\]]*$/;
// The type after a declared name (`v_secret constant text := ...`, `p_token character varying(80)`).
const SQL_TYPED = /^(?:constant\s+[A-Za-z_][\w.%]*(?:\s*\(\s*\d+\s*\))?(?:\s+not\s+null)?\s*(?::=|=|default\b)|character\s+varying\b)/i;
function isSqlReference(text: string, sep: string, wordAt: number, start: number): boolean {
  if (!sqlText.read) return false;
  if (/^\s{1,64}$/.test(sep)) return SQL_TYPED.test(text.slice(start, start + SQL_LOOK));
  const cast = /^':{0,2}$/.test(sep);
  if (!cast && !SQL_EQUALS.test(sep)) return false;
  SQL_RUN.lastIndex = start;
  const run = SQL_RUN.exec(text)?.[0] ?? "";
  if (run.length > SQL_LOOK) return false;
  if (cast) return SQL_KEY_CAST.test(sep + run);
  if (SQL_SESSION_CALL.test(run)) return !run.endsWith("current_setting(") || text[start + run.length] === "'";
  const [, table, column] = SQL_COLUMN.exec(run) ?? [];
  if (column === undefined) return false;
  const before = text.slice(Math.max(0, wordAt - SQL_LOOK), wordAt);
  const credential = credentialNameStrength(column) === "strong";
  if (table === undefined) return (/^[pvl]_[a-z]/.test(column) || credential && /^(?:in|arg)?_[a-z]/.test(column)) && /\s=\s/.test(sep);
  if (credential && (/\s=\s/.test(sep) || /\w"?\."?[\w$]*$/.test(before))) return true;
  if (/^(?:new|old|excluded|rec|[pvl]_[a-z_]+)$/.test(table)) return /\s=\s/.test(sep);
  const from = before.search(/\b(?:from|join|update|into)\s/i);
  return from >= 0 && /\b(?:where|on)\b/i.test(before.slice(from)) && before.slice(from).split(/\W+/).includes(table);
}
// Where a hidden value ends when brackets close after it (`(token = abc123def456)`): each closing bracket at its end that the
// value did not open and that pairs with one opened before the word, on its line and at most SQL_BRACKET_LOOK characters
// back, is kept, so the quoted clause still balances. A value longer than SQL_LOOK is hidden to its end.
const SQL_BRACKET_LOOK = 96;
function beforeClosers(text: string, sep: string, wordAt: number, start: number, end: number): number {
  if (!sqlText.read || text[end - 1] !== ")" || end - start > SQL_LOOK || !SQL_EQUALS.test(sep)) return end;
  let extra = 0;
  for (let i = start; i < end; i++) extra += text[i] === ")" ? 1 : text[i] === "(" ? -1 : 0;
  let kept = end;
  let closed = 0;
  if (extra <= 0) return end;
  const before = text.slice(Math.max(0, wordAt - SQL_BRACKET_LOOK), wordAt).replace(/^[\s\S]*\n|[^()]+/g, "");
  for (let i = before.length - 1; extra > 0 && i >= 0; i--) {
    if (before[i] === ")") closed++;
    else if (closed > 0) closed--;
    else if (kept - 1 > start && text[kept - 1] === ")") {
      kept--;
      extra--;
    } else break;
  }
  return kept;
}

// Whether a credential word's value is hidden. `before` is the character in front of the word, `first` the value's
// first character, and `value()` reads the whole value, only when the decision needs it.
function credentialValueHidden(key: string, sep: string, before: string, first: string, value: () => string): boolean {
  if (/^bearer$/i.test(key)) return true;
  // A child's excerpt lands in client-rendered coverage rows, where `[REDACTED]` reads as "a secret was
  // here". So a suffixed key redacts only an assignment-shaped value (`=` or `:` after the key) that looks like a
  // credential: quoted, or holding a digit or a symbol. `secret-scanning: gitleaks` is prose and stays.
  const assignment = /[=:]/.test(sep);
  // GitLab #1848: `passwd` and `pwd` redact only as a word of their own (`MYSQL_PWD=` is one, `OLDPWD=` is not)
  // and only an assignment: `cat /etc/passwd /etc/shadow` and `pwd && ls` are commands, not credentials. An
  // environment dump's `PWD=/home/app` is the working directory, so `pwd` keeps an absolute path. 283-R2-2: a path
  // (`/etc/passwd`, `./pwd`) is not the word, and the value must look like a credential (quoted, or holding a digit or a
  // symbol), so a shell error (`cat: /etc/passwd: Permission denied`, `bash: pwd: unrecognized option`) stays readable.
  if (/^(?:passwd|pwd)$/i.test(key)) {
    return assignment && !/[A-Za-z0-9/.]/.test(before) && !(/^pwd$/i.test(key) && /^[/~]/.test(first)) && (/["']/.test(sep) || /[^A-Za-z-]/.test(value()));
  }
  // The bare words redact as they always did, whatever the value's shape (`password=letterswork`, the bounded
  // line redactor's contract); only a word with a suffix (`secret-scanning`, `secrets`) is held to the credential shape.
  if (/^(?:token|api[_-]?key|password|secret)$/i.test(key)) return true;
  if (!assignment) return false;
  // The addendum to GitLab #1848: a suffixed key that names a key, token or password (`secret_key`,
  // `aws_secret_access_key`) redacts any assigned value, a letters-only one included; `secretary` stays a word.
  if (/^secret[_-][A-Za-z_-]*(?:key|token|password)$/i.test(key) || /["']/.test(sep)) return true;
  return /[^A-Za-z-]/.test(value());
}

// GitLab #1848, 283-R1-1: no match takes text it does not hide. A declined credential word gives back everything after
// the word, and the scan resumes there; a replace callback that returned its match unchanged had already taken the
// value, so a credential assignment after it (`cat /etc/passwd secret_key=...`, `echo $PWD password=...`,
// `secrets password=...`) printed. The pattern only looks ahead for eight value characters; a value is read to its end
// only when it is hidden or its shape decides, every value starting inside one run of non-space text shares that run's
// end, read once, and the scan only moves forward, so it stays linear. Returns the hidden value ranges.
//
// GitLab #2090: with `readInside`, the scan resumes at a hidden value's START, so a credential word inside that value is
// read. Resuming at its end skipped `password` in `token='abc,password='<secret>` (the token's value runs to the quote),
// and the password's own value, after that quote, printed. A word inside a hidden value is read only as an assignment
// (its separators hold `=` or `:`) or as a word of its own (no letter, digit, `_` or `$` before it), so the variable in
// `--token="$RENOVATE_TOKEN" --require-config=required` takes nothing after it. A value that starts inside a hidden
// value ends where that value ends (both run to the same space or quote), so it adds no range. Resuming elsewhere also
// changes which later words a pass matches, so this mode is an extra pass in the union, never a replacement.
//
// Review 317-S1-2 (round 1): with `glued` as well, a word inside a hidden value is read whatever its separator and
// whatever stands before it (`token: abc\npassword <secret>`, `token='abc,client_secret'<secret>'`), except in a shell or
// template variable reference, where the run of letters, digits and `_` before the word follows `$` or `${`
// (`--token="$RENOVATE_TOKEN" --require-config=required`). That run's start is tracked forward with the scan, so it is
// read once.
function credentialValueRanges(text: string, words: string, readInside = false, glued = false): [number, number][] {
  // 283-S1-2: the separator and value are optional, so a credential word with neither still matches, its whole run is
  // consumed and the scan resumes after it: `secret_secret_...` started a failed match at every `secret` and read the
  // rest of the run each time (MEASURED: 1.0 s for 80,000 characters).
  const pattern = new RegExp(words + String.raw`(?:(["'\s:=]+)(?=[^\s"']{8}))?`, "gi");
  // A value runs to the next whitespace or quote, so a password holding punctuation is covered whole.
  const valueRun = /[^\s"']*/y;
  let run = { start: -1, end: -1 };
  const valueEnd = (start: number): number => {
    if (start < run.start || start >= run.end) {
      valueRun.lastIndex = start;
      valueRun.exec(text);
      run = { start, end: valueRun.lastIndex };
    }
    return run.end;
  };
  const ranges: [number, number][] = [];
  let hiddenEnd = 0;
  // The start of the run of [A-Za-z0-9_] that ends at `at`; `at` never decreases between calls.
  let scanned = 0;
  let wordRunStart = 0;
  const runStartBefore = (at: number): number => {
    for (; scanned < at; scanned++) if (!/[A-Za-z0-9_]/.test(text[scanned]!)) wordRunStart = scanned + 1;
    return wordRunStart;
  };
  const variable = (at: number): boolean => {
    const runStart = runStartBefore(at);
    return text[runStart - 1] === "$" || (text[runStart - 1] === "{" && text[runStart - 2] === "$");
  };
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const key = match[1]!;
    const sep = match[3];
    const start = match.index + match[0].length;
    const ownWord = !/[A-Za-z0-9_$]/.test(text[match.index - 1] ?? "");
    const read = sep !== undefined && (match.index >= hiddenEnd || /[=:]/.test(sep) || (glued ? !variable(match.index) : ownWord));
    if (read && credentialValueHidden(key, sep, text[match.index - 1] ?? "", text[start]!, () => text.slice(start, valueEnd(start))) && !isSqlReference(text, sep, match.index, start)) {
      if (start >= hiddenEnd) {
        hiddenEnd = valueEnd(start);
        ranges.push([start, beforeClosers(text, sep, match.index, start, hiddenEnd)]);
      }
      pattern.lastIndex = readInside ? start : hiddenEnd;
    } else {
      pattern.lastIndex = match.index + key.length;
    }
  }
  return ranges;
}

// 283-R2-1: main's credential-word pass, parsed as main parsed it, so every value main hid is hidden here by
// construction. Main's replace was `/(bearer|token|api[_-]?key|password|secret[_-]?[A-Za-z_-]*)(["'\s:=]+)([^\s"']{8,})/gi`
// with the decision below, and every match, hidden or declined, consumed its value. Two changes keep that match set and
// make it linear (283-S1-2): the `secret` suffix is taken whole (no shorter suffix can be followed by a separator, which
// is never a suffix character), and the separator and value are optional, so a word with neither is consumed, where no
// match of main's could start (any word inside it ends at the same place, before the same character).
// GitLab #3849: in text its caller calls SQL, what isSqlReference reads as a reference, and a bracket beforeClosers keeps, is
// shown where main hid it.
function mainCredentialRanges(text: string): [number, number][] {
  const pattern = new RegExp(CREDENTIAL_WORD_MAIN + String.raw`(?:(["'\s:=]+)([^\s"']{8,}))?`, "gi");
  const ranges: [number, number][] = [];
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const [whole, key, , sep, value] = match as unknown as [string, string, string, string | undefined, string | undefined];
    if (sep === undefined || value === undefined) continue;
    const assignment = /[=:]/.test(sep);
    const looksLikeCredential = /["']/.test(sep) || /[^A-Za-z-]/.test(value);
    const bareWord = /^(?:token|api[_-]?key|password|secret)$/i.test(key);
    const start = match.index + whole.length - value.length;
    if (isSqlReference(text, sep, match.index, start)) continue;
    if (/^bearer$/i.test(key) || bareWord || (looksLikeCredential && assignment)) ranges.push([start, beforeClosers(text, sep, match.index, start, start + value.length)]);
  }
  return ranges;
}

// GitLab #2495: the passes above end a value at its first space or quote and need 8 characters there, so a quoted value
// of several words (`password="ab cd efgh"`, `token: 'Zq9wX7vB3n rest'`) printed whole, or all but its first word. This
// pass reads a credential word whose separators end in a quote (`\"` and `\'` too, as an escaped JSON log writes them)
// and takes everything up to the matching closing quote as the value, spaces included: the next same quote with no
// backslash before it (for an escaped opening, the next escaped same quote), or the end of the line when none comes, so
// an unterminated quote hides the rest of its line. The value is held to 8 characters, as the other passes hold it, and
// is hidden in two cases:
// - its first run is one the passes above already hide (8 characters, decided by credentialValueHidden): the rest of it
//   is hidden with it, after an assignment (`=` or `:` among the separators) or a space, never after a quote alone, which
//   closes a string more often than it opens a value (`fetch('/api/realtime-token').then(...)`);
// - otherwise only after an assignment to a key that is itself a credential's name, a bare word or a `secret_` name for a
//   key, token or password, with no letter, digit or `-` before it, or quoted alone (`password="my pass phrase"`,
//   `DB_PASSWORD: 'ab cd'`, `"password": "ab cd"`, never `"Hide password" : "Show password"`). An interface label keyed
//   by a compound name (`"newPassword": "New Password"`, `"forgot-password": "Forgot your password?"`, most of what the
//   first version of this pass blanked in the external corpus mirror) and prose (`the token "shown on screen"`)
//   stay as they were.
// A value that starts as the text after a closing quote does (`,` `;` `)` `]` `}`) is not one: the quote closed a string.
// It consumes no value, so every word inside a quoted value is read too, and it only adds ranges: the union hides at least
// what the passes above hid.
const QUOTED_LABEL = new RegExp(CREDENTIAL_WORD + String.raw`((?:["'\s:=]|\\["'])*)`, "gi");
const CREDENTIAL_NAME = /^(?:bearer|token|api[_-]?key|password|passwd|pwd|secret|secret[_-][A-Za-z_-]*(?:key|token|password))$/i;
const quotedPass = { read: true };
function quotedValueRanges(text: string): [number, number][] {
  return quotedPass.read ? readQuotedValues(text) : [];
}
// The pass itself, whatever the switch says: the line redactor runs main's rules and adds these ranges to what it prints.
function readQuotedValues(text: string): [number, number][] {
  return [...readQuotedOnly(text), ...assignedValueRanges(text)];
}
function readQuotedOnly(text: string): [number, number][] {
  if (!/["']/.test(text)) return [];
  const ranges: [number, number][] = [];
  // The first closing point at or after a start, per quote kind, escaped or not, and the next line end: starts only
  // grow, so each is searched forward from where the last search ended and the pass stays linear.
  const found = new Map<string, { from: number; at: number }>();
  // A quote with a backslash before it does not close (`\"` closes an escaped opening).
  const closeAt = (from: number, close: string): number => {
    const last = found.get(close);
    if (last !== undefined && from >= last.from && from <= last.at) return last.at;
    let at = text.indexOf(close, from);
    if (close === '"' || close === "'") while (at > 0 && text[at - 1] === "\\") at = text.indexOf(close, at + 1);
    if (at < 0) at = text.length;
    found.set(close, { from, at });
    return at;
  };
  QUOTED_LABEL.lastIndex = 0;
  for (let match = QUOTED_LABEL.exec(text); match; match = QUOTED_LABEL.exec(text)) {
    const key = match[1]!;
    const sep = match[3]!;
    const start = match.index + match[0].length;
    const quote = sep.at(-1);
    if (quote !== '"' && quote !== "'") continue;
    const end = Math.min(closeAt(start, sep.at(-2) === "\\" ? `\\${quote}` : quote), closeAt(start, "\n"));
    if (end - start < MIN_BARE_SECRET) continue;
    const value = text.slice(start, end);
    // What follows a quote that closes a string (`', directLink.token);`, `').filter(...)`): no value starts so.
    if (/^[,;)\]}]/.test(value)) continue;
    const before = text[match.index - 1] ?? "";
    const assignment = /[=:]/.test(sep);
    const decided = (): boolean => credentialValueHidden(key, sep, before, value[0]!, () => value);
    const extendsHidden = /^[^\s"']{8}/.test(value) && (assignment || /\s/.test(sep)) && decided();
    // A key closed by a quote is a name only when that quote also opens it (`"password": `, not `"Show password" : `).
    const keyQuote = /^\\?(["'])/.exec(sep)?.[1];
    const named = keyQuote === undefined ? !/[A-Za-z0-9-]/.test(before) : before === keyQuote;
    if (extendsHidden || (assignment && named && CREDENTIAL_NAME.test(key) && decided())) ranges.push([start, end]);
  }
  return ranges;
}

// Three passes, and the union of what they hide: main's own pass, so nothing main hid prints; the words main read giving
// back what they decline, which hides an assignment after a declined word (`secrets password=...`); and every word, for
// the words this change adds (`passwd`, `pwd`). One pass with every word let a new word's hidden value swallow a word main
// read in it (`passwd=password: <secret>`), and reading every word in a hidden value again blanked ordinary text after
// one (`--token="$RENOVATE_TOKEN" --require-config=required`; insideRanges says which inner words GitLab #2090 reads).
const credentialRanges = (text: string): [number, number][] =>
  [...mainCredentialRanges(text), ...credentialValueRanges(text, CREDENTIAL_WORD_MAIN), ...credentialValueRanges(text, CREDENTIAL_WORD)];

// GitLab #2090: both word lists again, reading inside hidden values. They are kept out of credentialRanges, whose
// ranges decide below whether a value main hid is carried or the input fails closed: a value these passes hid could
// change that decision, and the other path can show text the first one hid.
const insideRanges = (text: string): [number, number][] => [
  ...credentialValueRanges(text, CREDENTIAL_WORD_MAIN, true),
  ...credentialValueRanges(text, CREDENTIAL_WORD, true),
  ...credentialValueRanges(text, CREDENTIAL_WORD_MAIN, true, true),
  ...credentialValueRanges(text, CREDENTIAL_WORD, true, true),
];

// 283-R3-1: this change's URL, query and vendor-key rules run first and can remove a credential word glued to what they
// rewrite (`https://h?x=a@b,token <secret>`: the released host keeps the `?` and the query rule takes `,token`;
// `sk_live_<key>password=<secret>`: the key's tail takes `password`), so its value printed where main hid it. Main's
// credential pass also reads `asMain`, the text as main's own rules rewrote it, and a value it hides that the passes over
// `text` did not find is hidden wherever it is still in the output. A range of `asMain` does not index `text`, so the
// value is carried by its text, piece by piece around any `[REDACTED]` main's rules left inside it, or the input fails
// closed (below).
//
// GitLab #2252, review 353-R2-2: which path a text takes is decided over the whole text, and the line redactor reads one
// line at a time, so `report` says what this text decided: whether main hid a value these passes lost (`lost`; on the
// whole text that alone makes the inside values hidden by their text), whether it failed closed, the lost pieces the
// carried path hides by their text, the inside values carryInsideValues would hide, and main's own output. `failClosedAll`
// renders the text as the fail-closed path does, for a line of a text the line redactor knows has failed closed.
interface CredentialReport {
  lost: boolean;
  failedClosed: boolean;
  pieces: string[];
  inside: string[];
  mainOutput: () => string;
}
function redactCredentialWords(text: string, asMain: string, readInside: boolean, report?: (path: CredentialReport) => void, failClosedAll = false): string {
  const ranges = credentialRanges(text);
  const inside = readInside ? insideRanges(text) : [];
  // GitLab #2495 (461-S2-1's rule): every choice below (what main hid that was lost, carried or failed closed) is made on
  // main's ranges alone; the quoted ranges are hidden on top of whichever output the choice gives, so it hides at least
  // what main's output hides on the same text.
  const quoted = quotedValueRanges(text);
  const withInside = (redacted: string): string => carryInsideValues(redacted, text, ranges, inside);
  const mainRanges = mainCredentialRanges(asMain);
  const tell = (lost: boolean, failedClosed: boolean, pieces: string[]): void => report?.({
    lost, failedClosed, pieces,
    inside: inside.length > 0 ? insideValuesShown(text, ranges, inside) : [],
    mainOutput: () => hideRanges(asMain, mainRanges),
  });
  if (failClosedAll) {
    tell(false, true, []);
    return withInside(failClosed(asMain, mainRanges));
  }
  const out = hideRanges(text, ranges);
  // A value main hid more times than these passes did, counting each place once (the passes overlap).
  const found = new Map<string, number>();
  for (const key of new Set(ranges.map(([start, end]) => `${start}:${end}`))) {
    const [start, end] = key.split(":").map(Number) as [number, number];
    found.set(text.slice(start, end), (found.get(text.slice(start, end)) ?? 0) + 1);
  }
  const lost = mainRanges.map(([start, end]) => asMain.slice(start, end)).filter((value) => {
    const left = found.get(value) ?? 0;
    found.set(value, left - 1);
    return left <= 0;
  })
    .flatMap((value) => value.split("[REDACTED]")).filter(Boolean);
  if (lost.length === 0) {
    tell(false, false, []);
    return hideRanges(text, [...ranges, ...inside, ...quoted]);
  }
  // 283-R4-1, 283-S4-1, 283-R5-1, 283-S5-1: a piece still in the output whole is carried by its text, at most
  // CARRIED_BY_TEXT of them (searching once per piece grows with their number). A piece of any length not in the output
  // whole fails the input closed: this change's rules hid part of it, and what they left can be a single character
  // (`glpat-<token>:Zq`, `Hu!sk_live_<key>!n!`, `ab,pwd=<value>`). So does passing the bound. Failing closed is main's
  // own hiding, by position, with this change's vendor and credential-word rules over it.
  const pieces = [...new Set(lost)];
  const failing = (): string => {
    tell(true, true, []);
    return withInside(failClosed(asMain, mainRanges));
  };
  if (pieces.length > CARRIED_BY_TEXT) return failing();
  if (pieces.some((piece) => !out.includes(piece))) return failing();
  // 283-R4-2: a piece main's own output still shows somewhere (`https://` and `github.com/acme/repo.git` after a token
  // variable holding a user-only URL; `required` in a later error line) is ordinary text there, so carrying it by its
  // text would blank that text too. The input fails closed instead, which hides only the place main hid.
  const mainOutput = hideRanges(asMain, mainRanges);
  if (pieces.some((piece) => mainOutput.includes(piece))) return failing();
  tell(true, false, pieces);
  return withExtraHidden(withInside(redactConfiguredSecrets(out, pieces)), text, quoted);
}
const CARRIED_BY_TEXT = 64;

// GitLab #2090: on the carried and fail-closed paths the output no longer indexes `text`, so a value only the inside
// passes hide is carried by its text: each one the other passes left at least partly shown, at most CARRIED_BY_TEXT of
// them (past that, the rest print as on main). Every value is 8 or more characters, the length the credential words
// need, and this only adds hiding, so the output still hides everything its path hid.
function carryInsideValues(redacted: string, text: string, ranges: readonly [number, number][], inside: readonly [number, number][]): string {
  if (inside.length === 0) return redacted;
  const values = insideValuesShown(text, ranges, inside);
  return values.length === 0 ? redacted : redactConfiguredSecrets(redacted, values.slice(0, CARRIED_BY_TEXT));
}

function insideValuesShown(text: string, ranges: readonly [number, number][], inside: readonly [number, number][]): string[] {
  const depth = new Int32Array(text.length + 1);
  for (const [start, end] of ranges) {
    depth[start] = depth[start]! + 1;
    depth[end] = depth[end]! - 1;
  }
  // shownBefore[i]: how many of the first i characters no range of `ranges` covers.
  const shownBefore = new Int32Array(text.length + 1);
  for (let i = 0, open = 0; i < text.length; i++) {
    open += depth[i]!;
    shownBefore[i + 1] = shownBefore[i]! + (open > 0 ? 0 : 1);
  }
  return [...new Set(inside.filter(([start, end]) => shownBefore[end]! > shownBefore[start]!).map(([start, end]) => text.slice(start, end)))];
}

function hideRanges(text: string, ranges: readonly [number, number][]): string {
  let out = "";
  let last = 0;
  for (const [start, end] of [...ranges].sort((a, b) => a[0] - b[0])) {
    if (end <= last) continue;
    out += start > last ? `${text.slice(last, start)}[REDACTED]` : "";
    last = end;
  }
  return out + text.slice(last);
}

function failClosed(asMain: string, mainRanges: readonly [number, number][]): string {
  let out = hideRanges(asMain, mainRanges);
  for (const pattern of [VENDOR_KEY, SENDGRID_KEY]) out = out.replace(pattern, "[REDACTED]");
  return hideRanges(out, [...credentialRanges(out), ...quotedValueRanges(out)]);
}

// GitLab #1848: credentials the operator declared for this run that no variable name marks
// (run-audit's --readiness-authorizations values). Held to 8 or more characters, as a secret-named variable's
// value is: an approved variable can hold `true` or `test`, and blanking those would garble client rows.
const declaredCredentials: string[] = [];
export function setDeclaredCredentials(values: readonly string[]): void {
  declaredCredentials.splice(0, declaredCredentials.length, ...values.filter((value) => value.length >= MIN_BARE_SECRET));
}

// GitLab #2411: a Harvey child (mutation-scan, quality-scan) pattern-redacts what the client's code printed before the
// audit process reads it, and a declared credential hidden by value only after that loses any part the patterns hid
// first (`<letters>AKIA<key>` printed its letters). So run-audit names the declared variables to its children here, by
// name only (their values are in the environment every child inherits), and a child holds their values as its own.
// The name holds no secret word, so environmentCredentialValues does not take the list itself for a credential.
export function declareCredentialNamesToChildren(names: readonly string[]): void {
  if (names.length > 0) process.env.HARVEY_REDACTION_NAMES = names.join(",");
}
function namedDeclaredCredentials(): string[] {
  const names = process.env.HARVEY_REDACTION_NAMES;
  if (!names) return [];
  return names.split(",").flatMap((name) => {
    const value = Object.hasOwn(process.env, name) ? process.env[name] : undefined;
    return typeof value === "string" && value.length >= MIN_BARE_SECRET ? [value] : [];
  });
}

// GitLab #2449 (438-S1-2): the engagement's registry credential file (HARVEY_CLIENT_INSTALL_NPMRC) is written into a
// sandboxed install's HOME, where the client's install scripts can read it and print it bare, a shape no pattern rule
// finds. Its credential values are held by value: those of the file the variable names (so a run-audit parent and every
// Harvey child holds them from the start), and those of every file the sandbox wrote for a child in this process.
export const INSTALL_CREDENTIAL_FILE = "HARVEY_CLIENT_INSTALL_NPMRC";
const REGISTRY_SECRET_FIELDS = new Set(["_authToken", "_auth", "_password"]);

/**
 * The credential values of an npm configuration text, each as written and, for `_auth` and `_password` (base64), decoded
 * too; for `_auth` (`user:password`) also the password alone.
 */
export function registryCredentialValues(text: string): string[] {
  const values: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    const equals = line.indexOf("=");
    if (!line.startsWith("//") || equals < 0) continue;
    const key = line.slice(0, equals).trim();
    const field = key.slice(key.lastIndexOf(":") + 1);
    const value = line.slice(equals + 1).trim();
    if (!REGISTRY_SECRET_FIELDS.has(field) || value === "") continue;
    values.push(value);
    if (field === "_authToken") continue;
    const decoded = Buffer.from(value, "base64").toString("utf8");
    values.push(decoded);
    if (field === "_auth" && decoded.includes(":")) values.push(decoded.slice(decoded.indexOf(":") + 1));
  }
  return [...new Set(values)];
}

/** The fewest characters a registry credential value may have for Harvey to hide it by value (MIN_BARE_SECRET). */
export const REGISTRY_CREDENTIAL_MIN_LENGTH = MIN_BARE_SECRET;

const heldCredentialFiles = new Set<string>();
// A plain object, not a Map: the environment census reads this module's constants and does not model a Map.
const credentialFileValues: Record<string, string[]> = {};
/** Holds the credential values of the registry credential file at `path` for the rest of this process. */
export function holdRegistryCredentialFile(path: string): void {
  heldCredentialFiles.add(path);
}
function registryFileCredentials(): string[] {
  const paths = new Set(heldCredentialFiles);
  const named = process.env[INSTALL_CREDENTIAL_FILE];
  if (named) paths.add(named);
  return [...paths].flatMap((path) => {
    let values = Object.hasOwn(credentialFileValues, path) ? credentialFileValues[path] : undefined;
    if (values === undefined) {
      try {
        values = registryCredentialValues(readFileSync(path, "utf8")).filter((value) => value.length >= MIN_BARE_SECRET);
      } catch {
        values = [];
      }
      credentialFileValues[path] = values;
    }
    return values;
  });
}

/**
 * Every credential value this process holds: the declared ones, the environment's and the registry credential file's
 * (GitLab #1848, #2367, #2411, #2449).
 */
export function heldCredentials(): string[] {
  return [...declaredCredentials, ...namedDeclaredCredentials(), ...environmentCredentialValues(process.env), ...registryFileCredentials()];
}

// A target child's native diagnostic (test-runner stderr, failure messages) is written into
// persisted artifacts and the client-rendered report; client test output can carry credentials,
// including a held one of no recognisable shape that only its value finds (GitLab #2367). The
// whole text is redacted before the cut, so a value the cut would split is still found whole.
// The held values join what the pattern rules hide on the same text (GitLab #2411, redactCarrying): a held value that
// is a credential's anchor leaves the secret after it hidden, and one that holds a part the rules hide is hidden whole.
export function safeNativeDiagnostic(value: string): string {
  return redactSecretsThen(value, heldCredentials(), (redacted) => redacted.slice(0, 4_096));
}

export function redactJsonStrings(value: unknown, configuredSecrets: readonly string[]): unknown {
  if (typeof value === "string") return redactConfiguredSecrets(value, configuredSecrets);
  if (Array.isArray(value)) return value.map((entry) => redactJsonStrings(entry, configuredSecrets));
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, redactJsonStrings(entry, configuredSecrets)]));
}

// Where the credential label a text ends with starts (`password: `, `secret_key=`), or -1: a credential word followed by
// separators to the end, whose value is on the next line. Read backwards from the end, the separators and then the run
// of word characters before them, so a long run is read once; an end-anchored pattern started at every `secret` in a
// `secret_secret_...` line and read the rest each time (283-S1-2). The word is the earliest that reaches the separators:
// any `secret` in the run (its suffix runs to the run's end), or a fixed word the run ends with.
function unfinishedCredentialLabel(text: string): number {
  let separators = text.length;
  while (separators > 0 && CREDENTIAL_SEPARATOR.test(text[separators - 1]!)) separators--;
  if (separators === text.length) return -1;
  let runStart = separators;
  while (runStart > 0 && /[A-Za-z_-]/.test(text[runStart - 1]!)) runStart--;
  const run = text.slice(runStart, separators);
  const starts = [run.search(/secret/i), /(?:bearer|token|api[_-]?key|password|passwd|pwd)$/i.exec(run)?.index ?? -1].filter((index) => index >= 0);
  // GitLab #2252: an Authorization header whose scheme, or whose credential, is on a later line. The Authorization rule
  // and schemeCredentialStream read across the line break (`authorization:\nBearer = <credential>`,
  // `Authorization: Basic\n <credential>`), so the label is held from `authorization`, its separators and the scheme.
  let authorizationEnd = /^(?:basic|bearer)$/i.test(run) ? runStart : separators;
  if (authorizationEnd === runStart) while (authorizationEnd > 0 && CREDENTIAL_SEPARATOR.test(text[authorizationEnd - 1]!)) authorizationEnd--;
  if (authorizationEnd < runStart || authorizationEnd === separators) {
    const word = authorizationEnd - "authorization".length;
    if (word >= 0 && text.slice(word, authorizationEnd).toLowerCase() === "authorization") starts.push(word - runStart);
  }
  return starts.length > 0 ? runStart + Math.min(...starts) : -1;
}

interface BoundedLineRedactor {
  write(chunk: string): void;
  end(): void;
}

// Where the run of a key marker's label characters ([A-Z0-9 ], `BEGIN` and `END` among them) that ends at `end` starts.
// The run can be the whole text, so it is read by character code.
function labelRunStart(text: string, end: number): number {
  let start = end;
  while (start > 0) {
    const code = text.charCodeAt(start - 1);
    if (code !== 32 && (code < 48 || code > 57) && (code < 65 || code > 90)) break;
    start--;
  }
  return start;
}

// GitLab #2176: the line redactor reads one line at a time, and a private-key block's body lines hold no BEGIN line, so
// each printed. This follows the open block across lines, as PRIVATE_KEY_BLOCK reads a whole text: a BEGIN line's
// label opens it, only an END line naming the same label closes it, and another `-----BEGIN ` inside it, or no END,
// keeps it open to the stream's end. It is fed each piece of a line as it arrives, so a line too long to keep is still
// read, and keeps the last KEY_MARKER_KEEP characters for a marker cut between pieces. `lineEnd` says how much of the line
// just ended lies inside a block that was open when the line began: none (-1), up to an offset just past its END, or all
// of it (Infinity).
//
// Found under GitLab #2242: the END was matched by a pattern built from the open label, and a label of about 60,000
// characters made it too large to compile, so the line redactor and redactSecretsTail threw. The END's label is now
// read by one fixed pattern and compared. And a BEGIN line whose label ran past KEY_MARKER_KEEP when a piece ended lost
// its first dash, so its block was never opened and its body printed. Such a piece keeps `-----BEGIN ` and the label's
// last KEY_MARKER_KEEP characters instead; a label known only in part matches no END, so if that BEGIN line ends a key
// label its block runs to the stream's end. An END line cut the same way is not seen, so its block stays open.
const KEY_BLOCK_BEGIN = /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----/g;
const KEY_BLOCK_END = /-----END ([A-Z0-9 ]*)-----|-----BEGIN /g;
const KEY_MARKER_KEEP = 1_024;
const TO_STREAM_END = "\u0000to-stream-end\u0000";
function createKeyBlockTracker(): { feed(piece: string): void; lineEnd(): number; open(): string | undefined; begun(): number } {
  let open: string | undefined;
  let begun = 0;
  let openAtLineStart: string | undefined;
  let closedAt = -1;
  let keep = "";
  let labelCut = false;
  let fed = 0;
  let resume = 0;
  return {
    feed(piece: string): void {
      const text = keep + piece;
      // The line offset of text[0]; a kept `-----BEGIN ` put back over a cut label is not part of the line.
      const base = fed - keep.length + (labelCut ? "-----BEGIN ".length : 0);
      let from = resume;
      for (;;) {
        const pattern = open === undefined ? KEY_BLOCK_BEGIN : open === TO_STREAM_END ? undefined : KEY_BLOCK_END;
        if (pattern === undefined) break;
        pattern.lastIndex = from;
        const marker = pattern.exec(text);
        if (marker === null) break;
        from = marker.index + marker[0].length;
        if (open === undefined) {
          open = labelCut && marker.index === 0 ? TO_STREAM_END : marker[1]!;
          begun++;
        } else if (marker[1] === undefined) {
          open = TO_STREAM_END;
        } else if (marker[1] === open) {
          if (openAtLineStart !== undefined && closedAt < 0) closedAt = base + from;
          open = undefined;
        } else {
          // Another label's END: its closing dashes can begin the next marker, as PRIVATE_KEY_BLOCK reads them.
          from -= 5;
        }
      }
      fed += piece.length;
      let cut = Math.max(0, text.length - KEY_MARKER_KEEP);
      labelCut = false;
      if (open === undefined && cut > 0) {
        // The piece can end inside the label or inside the four dashes that can follow it before the fifth.
        let labelEnd = text.length;
        while (labelEnd > text.length - 4 && text[labelEnd - 1] === "-") labelEnd--;
        const run = labelRunStart(text, labelEnd);
        if (run >= 5 && run - 5 < cut && text.startsWith("-----BEGIN ", run - 5)) {
          if (run + 6 < cut) {
            keep = `-----BEGIN ${text.slice(cut)}`;
            labelCut = true;
            resume = 0;
            return;
          }
          cut = run - 5;
        }
      }
      keep = text.slice(cut);
      resume = Math.max(0, from - cut);
    },
    lineEnd(): number {
      const hiddenTo = openAtLineStart === undefined ? -1 : closedAt >= 0 ? closedAt : Infinity;
      openAtLineStart = open;
      closedAt = -1;
      // 346-R1-1: a label cut at the end of a line is not continued by the next one; a stale flag opened the next
      // line's first key block to the stream's end, so every later line was dropped.
      keep = "";
      labelCut = false;
      fed = 0;
      resume = 0;
      return hiddenTo;
    },
    open: () => open,
    begun: () => begun,
  };
}

// GitLab #2188: the last `lines` lines of a long text as redactSecrets shows them, reading at most TAIL_WINDOW
// characters. The fix pipeline keeps 50 lines of a client's output (up to 32 MiB); redacting all of it took seconds on a
// credential-dense log (MEASURED 2026-11-25: 410 ms for 1.6 MB of Authorization lines at load 3.5).
//
// The window starts at the first point at or after `length - TAIL_WINDOW` that no credential the redactor reads can
// span: right after whitespace, at the start of a run, where the word before the separators in front of it is no
// credential label (the words unfinishedCredentialLabel reads, and `authorization` and `basic` for the Authorization
// rule), where no configured value holding whitespace runs across it, and not inside a key block's BEGIN or END line. No
// other rule reads across whitespace: a value, URL userinfo, an http query and a token pattern stop at it. A private-key
// block open there is replayed with its BEGIN line, so the window hides it to its END as the whole text would; one holding
// another BEGIN runs to the end, so all of it is hidden. With no such point in the window (one long line, or every run
// behind a label), the tail is hidden whole.
//
// Fix round 1 (342-R1-2, 342-S1-2): hiding by value is carried from the text before the window. The after-pass values
// that text yields (each key block and body run, the credential after `authorization: Bearer =`, the credential words'
// values in a scheme tail, read up to SCHEME_TAIL past the window's start) join the window's own after-pass, so a value
// labelled before the window is hidden where it appears again inside it. The read is bounded: past COVER_BUDGET
// characters of distinct values the whole text would be hidden anyway, so the tail is hidden whole, as the whole-capture
// scrub hid it. Not carried (GitLab #2237): the values redactCredentialWords carries by text on its carried and
// fail-closed paths (`lost` pieces and carryInsideValues), which only a full read of the text before the window finds.
//
// GitLab #2241: the scheme tails' read was stopped by a 1 s clock, so whether a tail printed depended on the machine's
// speed and load, and request logs of 6 to 32 MiB lost their tail. It is now bounded by TAIL_PREPASS_WORK characters read,
// counted on the input as schemeCredentialStream says, so a capture always gives the same tail. Past the budget the tail
// is withheld and says so (TAIL_WITHHELD), where the bare `[REDACTED]` read as "a secret was here". MEASURED 2026-11-25
// at load 2 to 3: a curl -v or JSON headers log of 32 MiB, the capture's cap, reads about 14 Mi characters and prints;
// a capture that reaches the budget stops after about 0.7 s.
const TAIL_WINDOW = 1_048_576;
const TAIL_LOOKBACK = 4_096;
// 2^26, written out: the environment census models no operator in a module constant.
const TAIL_PREPASS_WORK = 67_108_864;
const UNPLACED_TAIL_WITHHELD = "[REDACTED: output tail withheld because its credential-bearing runs could not be placed in it]";
const TAIL_WITHHELD = "[REDACTED: output tail withheld because the earlier output holds more credential-bearing text than Harvey's redaction budget covers]";
export function redactSecretsTail(text: string, lines: number, configuredSecrets: readonly string[] = []): string {
  const lastLines = (redacted: string): string => {
    const all = redacted.split("\n");
    return all.slice(Math.max(0, all.length - lines)).join("\n");
  };
  if (text.length <= TAIL_WINDOW) return lastLines(redactSecrets(text, configuredSecrets));
  const start = safeWindowStart(text, text.length - TAIL_WINDOW, configuredSecrets);
  if (start === undefined) return "[REDACTED]";
  const blocks = createKeyBlockTracker();
  blocks.feed(text.slice(0, start));
  const open = blocks.open();
  if (open === TO_STREAM_END) return "[REDACTED]";
  const carried = carriedByValue(text.slice(0, start + SCHEME_TAIL));
  if (carried === "cover") return "[REDACTED]";
  if (carried === "work") return TAIL_WITHHELD;
  const replay = open === undefined ? "" : `-----BEGIN ${open}-----\n`;
  const window = replay + text.slice(start);
  // GitLab #2495 (461-S2-1's rule): the window starts where main's does. A quoted value it starts inside opened before it,
  // so the value is read on its whole line and hidden on top of the window's redaction.
  const lineStart = text.lastIndexOf("\n", start - 1) + 1;
  const lineEnd = text.indexOf("\n", start);
  const opened = quotedValueRanges(text.slice(lineStart, lineEnd < 0 ? text.length : lineEnd))
    .map(([from, to]): [number, number] => [from + lineStart - start + replay.length, to + lineStart - start + replay.length]);
  // GitLab #2756: this change's ranges, read on the window's own text, hidden on top of that output, line breaks kept.
  const shown = withExtraHidden(redactCarrying(window, configuredSecrets, carried), window, opened.map(([from, to]) => [Math.max(from, replay.length), to]));
  // GitLab #3038: the window read again with invisible characters taken out, what that hides hidden on the window as written.
  const view = withoutInvisible(window);
  const stripped = view ? rangesOfStripped(view, withExtraHidden(redactCarrying(view.text, withStrippedHeld(configuredSecrets), carried), view.text, wideRangesOn(view.text))) : [];
  if (!stripped) return UNPLACED_TAIL_WITHHELD;
  // GitLab #2554: the window can start inside a cookie header, so the headers are read from the lines before it too.
  const cookiesFrom = text.lastIndexOf("\n", Math.max(0, lineStart - TAIL_LOOKBACK)) + 1;
  const cookies = quotedPass.read ? cookieHeaderRanges(text.slice(cookiesFrom)).ranges
    .map(([from, to]): [number, number] => [from + cookiesFrom - start + replay.length, to + cookiesFrom - start + replay.length]) : [];
  return lastLines(withExtraHidden(shown, window, [...wideRangesOn(window), ...cookies, ...stripped].map(([from, to]): [number, number] => [Math.max(from, replay.length), to]), true));
}

// The distinct after-pass values of `prefix`; "cover" once their length passes COVER_BUDGET (the cover would hide the
// whole text), "work" once the scheme tails' read passes TAIL_PREPASS_WORK.
// GitLab #2495 (461-S2-1's rule): whether the tail is hidden whole is decided as main decides it, with the quoted pass off;
// the quoted values the scheme tails hold join the carried values on top, read under a budget of their own past which
// they are left out (the window still hides each one it reads itself).
function carriedByValue(prefix: string): string[] | "cover" | "work" {
  const asMain = withoutQuotedPass(() => carriedByValueAsMain(prefix));
  if (typeof asMain === "string" || !quotedPass.read || !/["']/.test(prefix)) return asMain;
  const values = new Set(asMain);
  const work: SchemeTailWork = { spent: 0, limit: TAIL_PREPASS_WORK, read: new Set() };
  let extra = 0;
  for (const value of schemeCredentialStream(prefix, work)) {
    if (values.has(value)) continue;
    extra += value.length;
    if (extra > COVER_BUDGET) break;
    values.add(value);
  }
  return [...values];
}
function carriedByValueAsMain(prefix: string): string[] | "cover" | "work" {
  const values = new Set<string>();
  let total = 0;
  const work: SchemeTailWork = { spent: 0, limit: TAIL_PREPASS_WORK, read: new Set() };
  for (const stream of [privateKeyPieceStream(prefix), schemeCredentialStream(prefix, work)]) {
    for (const value of stream) {
      if (values.has(value)) continue;
      values.add(value);
      total += value.length;
      if (total > COVER_BUDGET) return "cover";
    }
  }
  return work.spent > work.limit ? "work" : [...values];
}

function safeWindowStart(text: string, from: number, configuredSecrets: readonly string[]): number | undefined {
  const spaced = spacedConfiguredLength(configuredSecrets);
  const runStart = /(?<=\s)[^"'\s:=]/g;
  runStart.lastIndex = from;
  // 342-R1-1, 342-S1-1: a key block's BEGIN or END line holds spaces (`-----BEGIN RSA PRIVATE KEY-----`), and a window
  // that started after one saw no BEGIN, so the key's body printed. Each marker from its first dash to the end of its
  // label is read once, forward with the candidates, and no candidate inside one is taken.
  //
  // GitLab #2242: the scan began a fixed 1,024 characters before `from`, so a marker whose label ran longer began
  // before it, was not seen, and a window could start inside its BEGIN line. A marker that covers `from` holds it in
  // its run of label characters (`BEGIN` and `END` are label characters too), and its five dashes end right where that
  // run starts, so the scan begins five characters before the run that `from` is in. Walking back over that run reads
  // it once, as the scan forward then does.
  const marker = /-----(?:BEGIN|END) [A-Z0-9 ]*/g;
  marker.lastIndex = Math.max(0, labelRunStart(text, from) - 5);
  let inMarker = marker.exec(text);
  for (let found = runStart.exec(text); found; found = runStart.exec(text)) {
    const at = found.index;
    while (inMarker && inMarker.index + inMarker[0].length < at) inMarker = marker.exec(text);
    if (inMarker && inMarker.index < at) continue;
    let word = at;
    while (word > at - TAIL_LOOKBACK && word > 0 && CREDENTIAL_SEPARATOR.test(text[word - 1]!)) word--;
    let wordStart = word;
    while (wordStart > at - TAIL_LOOKBACK && wordStart > 0 && /[A-Za-z_-]/.test(text[wordStart - 1]!)) wordStart--;
    if (wordStart <= at - TAIL_LOOKBACK) continue;
    const run = text.slice(wordStart, word);
    if (/secret/i.test(run) || /(?:bearer|token|api[_-]?key|password|passwd|pwd|authorization|basic)$/i.test(run)) continue;
    if (spaced > 0 && spansConfigured(text, at, spaced, configuredSecrets)) continue;
    return at;
  }
  return undefined;
}

// The longest configured value that holds whitespace (a family's base or suffix, a host-scoped piece), or 0: only such a
// value can run across a point right after whitespace.
function spacedConfiguredLength(configuredSecrets: readonly string[]): number {
  let longest = 0;
  for (const secret of configuredSecrets) {
    if (secret.startsWith(PREFIX_FAMILY)) {
      const [base, ends] = JSON.parse(secret.slice(PREFIX_FAMILY.length)) as [string, FamilyEnd[]];
      const suffixes = ends.map((end) => (typeof end === "number" ? "" : end[1]));
      if (/\s/.test(base) || suffixes.some((suffix) => /\s/.test(suffix))) longest = Math.max(longest, base.length + Math.max(0, ...suffixes.map((suffix) => suffix.length)));
    } else if (/\s/.test(secret)) {
      longest = Math.max(longest, secret.length);
    }
  }
  return longest;
}

// Whether a configured value covers `at - 1` and `at` together: the text around the point, redacted whole, differs from
// its two halves redacted apart (two hidden runs that meet at the point count too, which only skips a safe point).
function spansConfigured(text: string, at: number, reach: number, configuredSecrets: readonly string[]): boolean {
  const before = text.slice(Math.max(0, at - reach), at);
  const after = text.slice(at, at + reach);
  return redactConfiguredSecrets(before + after, configuredSecrets) !== redactConfiguredSecrets(before, configuredSecrets) + redactConfiguredSecrets(after, configuredSecrets);
}

// GitLab #2252: the values the line redactor has hidden by value, for every later line. The whole-text scrub's after-pass
// hides each key block, each body run and each scheme credential value wherever it occurs, so a body run repeated after
// its block was hidden there and printed from the line redactor, which read each line alone. Values arrive a line at a
// time, and rebuilding one automaton per line was quadratic, so they are kept in groups whose sizes fall by powers of two
// (a group is merged with the one before it while that one is no larger by level): a value is rebuilt once per level it
// climbs, at most log2(2 x COVER_BUDGET) times, and a line is scanned once per group, at most 20 groups. `work` counts
// both, the characters each build inserted and each scan read.
//
// Review 353-R1-2: the budget is the whole-text scrub's own total, counted once per distinct value: every key block's text
// from its BEGIN to its END (`count`, when the block closes, since no single line holds it), every body run and every
// scheme credential value (`addCounted`). Past COVER_BUDGET of that total the whole-text scrub hides the whole text, so the
// line redactor withholds the rest. Values the whole-text scrub hides by their text without counting them (inside values,
// once its path carries them: CredentialPath, `addExtra`) are hidden too and bounded on their own at COVER_BUDGET, the
// automaton's memory bound; past it the rest is withheld as well. Lost pieces are kept apart (CredentialPath.pieces), since
// the whole text stops hiding them by their text once it fails closed.
interface CarriedWork {
  built: number;
  scanned: number;
}
interface CarriedValues {
  addCounted(values: readonly string[]): boolean;
  count(value: string): boolean;
  addExtra(values: readonly string[]): boolean;
  cover(text: string): Uint8Array | undefined;
}
function createCarriedValues(work: CarriedWork = { built: 0, scanned: 0 }): CarriedValues {
  const counted = new Set<string>();
  const inserted = new Set<string>();
  let total = 0;
  let extra = 0;
  let insertedChars = 0;
  const groups: { values: string[]; chars: number; automaton: CoverAutomaton }[] = [];
  const level = (chars: number): number => Math.floor(Math.log2(chars));
  // Once the scans since the last merge read four times the values' length, every group is merged into one, so lines after
  // the values stop arriving are scanned once; the merge costs at most a quarter of the scanning that paid for it.
  let scannedSinceMerge = 0;
  const build = (values: string[], chars: number): void => {
    work.built += chars;
    groups.push({ values, chars, automaton: buildCoverAutomaton(values) });
  };
  const countOnce = (value: string): void => {
    if (value.length === 0 || counted.has(value)) return;
    counted.add(value);
    total += value.length;
  };
  const insert = (values: readonly string[]): void => {
    const fresh: string[] = [];
    for (const value of values) {
      if (value.length === 0 || inserted.has(value)) continue;
      inserted.add(value);
      fresh.push(value);
    }
    if (fresh.length === 0) return;
    let group = { values: fresh, chars: fresh.reduce((sum, value) => sum + value.length, 0) };
    insertedChars += group.chars;
    while (groups.length > 0 && level(groups.at(-1)!.chars) <= level(group.chars)) {
      const before = groups.pop()!;
      group = { values: [...before.values, ...group.values], chars: before.chars + group.chars };
    }
    build(group.values, group.chars);
  };
  return {
    addCounted(values: readonly string[]): boolean {
      for (const value of values) countOnce(value);
      if (total > COVER_BUDGET) return false;
      insert(values);
      return true;
    },
    count(value: string): boolean {
      countOnce(value);
      return total <= COVER_BUDGET;
    },
    addExtra(values: readonly string[]): boolean {
      for (const value of values) if (value.length > 0 && !inserted.has(value)) extra += value.length;
      if (extra > COVER_BUDGET) return false;
      insert(values);
      return true;
    },
    cover(text: string): Uint8Array | undefined {
      let covered: Uint8Array | undefined;
      for (const { automaton } of groups) {
        work.scanned += text.length;
        scannedSinceMerge += text.length;
        const marks = automatonCover(automaton, text);
        if (!marks) continue;
        if (!covered) covered = marks;
        else for (let i = 0; i < text.length; i++) covered[i]! |= marks[i]!;
      }
      if (groups.length > 1 && scannedSinceMerge > 4 * insertedChars) {
        const all = groups.splice(0).flatMap((group) => group.values);
        build(all, all.reduce((sum, value) => sum + value.length, 0));
        scannedSinceMerge = 0;
      }
      return covered;
    },
  };
}

// GitLab #2252: a line too long to print is still read for the values it carries, up to COVER_BUDGET characters (a longer
// line inside a key block passes the budget as the whole-text scrub's block value). Past that its values are unknown, and
// it can carry some only if it holds a credential word (the inside values), `authorization` (a scheme tail) or a key block
// (the tracker's BEGIN count); such a line withholds the rest of the output. Each word is at most 13 characters, so 12 are
// kept between pieces.
const MAY_CARRY = /bearer|token|api[_-]?key|passwd|password|pwd|secret|authorization/i;

// GitLab #2252: the line redactor's two fail-closed notices. Each says what is withheld and why.
const LINES_WITHHELD_BUDGET = "[REDACTED: the rest of this output is withheld because the earlier output holds more credential-bearing text than Harvey's redaction budget covers]\n";
const LINES_WITHHELD_LONG_LINE = "[REDACTED: the rest of this output is withheld because a line too long for Harvey to check held credential-bearing text that later lines could repeat]\n";

// Review 353-S1-2: corpus-m8 forwards a child's stdout and stderr into one CI log through two line redactors, so a value
// one hid printed from the other. Redactors given the same scope share what they hid by value and whether the output is
// withheld; `withheld` returns the notice once it is (corpus-m8 records it in the target's result).
interface LineRedactionScope {
  readonly withheld: () => string | undefined;
}
// Review 353-R2-2: the whole-text scrub's path in redactCredentialWords, followed forward from line to line. The whole text
// hides its inside values by their text once main hid any value its passes lost (`lostSeen`; values read before that wait
// in `pending`), and its lost pieces by their text unless it fails closed. It fails closed once main's own output shows a
// lost piece, once there are more than CARRIED_BY_TEXT pieces, or once a line fails closed by itself; after that it hides
// no piece by its text, and every later line is rendered as the fail-closed path renders it (`failedClosed`), which hides
// what main's rules hide (the URL user names this tree releases among them).
interface CredentialPath {
  lostSeen: boolean;
  failedClosed: boolean;
  pending: Set<string>;
  pendingChars: number;
  readonly pieces: CarriedValues;
  readonly pieceSet: Set<string>;
}
interface ScopeInternals extends LineRedactionScope {
  readonly carried: CarriedValues;
  readonly path: CredentialPath;
  notice: string | undefined;
}
function newScope(work?: CarriedWork): ScopeInternals {
  const scope: ScopeInternals = {
    carried: createCarriedValues(work),
    path: { lostSeen: false, failedClosed: false, pending: new Set(), pendingChars: 0, pieces: createCarriedValues(), pieceSet: new Set() },
    notice: undefined,
    withheld: () => scope.notice,
  };
  return scope;
}
export function createLineRedactionScope(): LineRedactionScope {
  return newScope();
}

export function createBoundedLineRedactor(options: {
  write: (redacted: string) => void;
  maxLineChars?: number;
  onRedacted?: (redacted: string) => void;
  scope?: LineRedactionScope;
  // GitLab #2252: counts the carried values' work (src/secret-redact.test.ts pins its bound).
  work?: CarriedWork;
}): BoundedLineRedactor {
  const maxLineChars = options.maxLineChars ?? 64 * 1024;
  if (!Number.isSafeInteger(maxLineChars) || maxLineChars < 1) throw new Error("maxLineChars must be a positive safe integer");
  const scope = (options.scope as ScopeInternals | undefined) ?? newScope(options.work);
  const carried = scope.carried;
  const withheld = (): boolean => scope.notice !== undefined;
  // 353-R1-2: the text of the key block followed across lines, from its BEGIN, counted as one value when it closes.
  let blockText: string | undefined;
  // A line too long to print: its text while it is no longer than COVER_BUDGET, then whether it may carry (MAY_CARRY);
  // and whether context held from the line before reaches it (353-S1-1).
  let begunAtLineStart = 0;
  let longLine: string | undefined;
  let longLineLabel = "";
  let longLineHeld = false;
  let longLineHeldRaw = "";
  // 353-R2-2: the raw text of the line that left a label or hideNextValue held, with the blank lines after it.
  let heldRaw = "";
  // GitLab #2756: the shapes that span lines, read one line at a time with the line printed before it (a name whose value is
  // on this line). A heredoc is read only with its terminator line, which a stream has not printed yet, so here none is: the
  // line redactor reads a heredoc body as main does. Read on the physical line alone, which ends `raw` (a held label can put
  // earlier lines before it), so no range crosses a line break (31-R1-2).
  let wideLineBefore = "";
  // GitLab #2554: the header that reads this line, when the line before it ended inside a cookie header.
  let cookieLineBefore = "";
  const wideLineRanges = (raw: string, line: string): [number, number][] => {
    const offset = raw.length - line.length;
    const content = line.endsWith("\n") ? line.slice(0, -1) : line;
    const onLine = (before: string, ranges: readonly [number, number][]): [number, number][] => ranges
      .map(([from, to]): [number, number] => [offset + Math.max(0, from - before.length), offset + Math.min(content.length, to - before.length)])
      .filter(([from, to]) => to > from);
    const before = wideLineBefore;
    wideLineBefore = `${content}\n`;
    const cookieBefore = cookieLineBefore;
    const cookies = cookieHeaderRanges(`${cookieBefore}${content}\n`);
    cookieLineBefore = cookies.resume === undefined ? "" : `${cookies.resume}\n`;
    return [...onLine(before, withCookies(before + content)), ...onLine(cookieBefore, cookies.ranges)];
  };
  let mayCarry = false;
  let mayCarryKeep = "";
  let buffered = "";
  let discardingLongLine = false;
  let pendingSecretLabel = "";
  let pendingBlankLines = 0;
  let pendingContinuations = "";
  let suppressedBlankLines = false;
  // GitLab #2090: a line can end in a credential label that redaction hid inside an earlier value
  // (`token Zq9tokenvalue,password:` hides `Zq9tokenvalue,password:` whole), so the redacted line shows no label to hold,
  // and the next line's value printed. Where the redaction without the #2090 passes still shows the label, that label is
  // held as it was before them, so the next line reads exactly as it did, and it is cut from the front of that output (it
  // was hidden once). Otherwise the next line that holds more than separators is read alone, as before, and its first
  // value is hidden whatever its shape.
  let labelHidden = false;
  let hideNextValue = false;
  const keyBlocks = createKeyBlockTracker();

  const emit = (value: string): void => {
    if (withheld()) return;
    options.write(value);
    options.onRedacted?.(value);
  };
  const withhold = (notice: string): void => {
    emit(notice);
    scope.notice ??= notice;
  };
  // What a text's report adds to the path (CredentialPath): the lost pieces its carried path hid by their text, and its
  // inside values, hidden by their text once main has hidden a value the passes lost. Not counted toward the whole-text
  // scrub's budget, which counts only the after-pass; bounded on their own (CarriedValues.addExtra). False past a bound.
  const path = scope.path;
  const follow = (report: CredentialReport): boolean => {
    let fits = true;
    if (report.failedClosed && report.lost) path.failedClosed = true;
    for (const piece of path.failedClosed ? [] : report.pieces) {
      if (path.pieceSet.has(piece)) continue;
      path.pieceSet.add(piece);
      if (path.pieceSet.size > CARRIED_BY_TEXT) {
        path.failedClosed = true;
        break;
      }
      fits = path.pieces.addExtra([piece]) && fits;
    }
    if ((report.lost || path.failedClosed) && !path.lostSeen) {
      path.lostSeen = true;
      fits = carried.addExtra([...path.pending]) && fits;
      path.pending.clear();
    }
    if (path.lostSeen) return carried.addExtra(report.inside) && fits;
    for (const value of report.inside) {
      if (path.pending.has(value)) continue;
      path.pending.add(value);
      path.pendingChars += value.length;
    }
    return path.pendingChars <= COVER_BUDGET && fits;
  };
  // The report of a text this redactor does not print: a line joined to the context held from the line before it (a label
  // hidden inside a value, or hideNextValue), read as the whole text reads it (353-R2-1, 353-S2-1, 353-R2-2).
  const followText = (text: string): void => {
    let report: CredentialReport | undefined;
    redactSecretsWith(text, [], true, (made) => { report = made; }, path.failedClosed);
    if (report !== undefined && !follow(report)) withhold(LINES_WITHHELD_BUDGET);
  };
  // redactSecrets as the whole text's path renders this line, with every value an earlier line hid by its text hidden too;
  // this text's own after-pass values join them (counted), and so does what its report adds (follow). A key block this
  // text leaves open is counted whole when it closes (353-R1-2), not as the part on this line. A carried lost piece that
  // main's own rules show on this line fails the whole text closed, and the line is rendered so. Past either budget the
  // rest of the output, this text included, is withheld.
  const redactLine = (text: string): string => {
    const own = afterPassValues(text);
    let counted = own;
    const open = keyBlocks.open();
    if (open !== undefined && open !== TO_STREAM_END) {
      // The open block's part on this line still hides it here (a PGP BEGIN line matches no token pattern).
      const partial = own.find((value) => value.startsWith("-----BEGIN ") && text.endsWith(value));
      if (partial !== undefined) {
        counted = own.filter((value) => value !== partial);
        blockText = partial;
      }
    }
    let report: CredentialReport | undefined;
    const render = (failClosedAll: boolean): string => redactSecretsWith(text, [], true, (made) => { report = made; }, failClosedAll);
    let renderedClosed = path.failedClosed;
    let base = render(renderedClosed);
    if (!renderedClosed && path.pieceSet.size > 0 && path.pieces.cover(report!.mainOutput()) !== undefined) {
      path.failedClosed = true;
    }
    let fits = follow(report!);
    if (path.failedClosed && !renderedClosed) {
      renderedClosed = true;
      base = render(true);
      fits = follow(report!) && fits;
    }
    const redacted = redactCovered(base, own, (out) => {
      const marks = carried.cover(out);
      const pieces = renderedClosed ? undefined : path.pieces.cover(out);
      if (!marks || !pieces) return marks ?? pieces;
      for (let i = 0; i < out.length; i++) marks[i]! |= pieces[i]!;
      return marks;
    });
    if (!carried.addCounted(counted) || !fits) withhold(LINES_WITHHELD_BUDGET);
    return redacted;
  };
  const suppressLongLine = (): void => {
    emit(`[diagnostic line exceeded ${maxLineChars} characters; content suppressed]\n`);
  };
  const pendingPrefix = (): string => pendingSecretLabel + pendingContinuations;
  const redactPending = (text: string): string => {
    const redacted = redactLine(text);
    return labelHidden && redacted.startsWith(pendingSecretLabel) ? redacted.slice(pendingSecretLabel.length) : redacted;
  };
  const clearPending = (): void => {
    pendingSecretLabel = "";
    pendingBlankLines = 0;
    pendingContinuations = "";
    suppressedBlankLines = false;
    labelHidden = false;
  };
  const emitSuppressedBlankLines = (): void => {
    if (suppressedBlankLines) emit("[diagnostic blank continuation exceeded 8 lines; extra blank lines suppressed]\n");
  };
  const flushPending = (): void => {
    hideNextValue = false;
    heldRaw = "";
    if (!pendingSecretLabel) return;
    emit(redactPending(pendingPrefix()));
    emitSuppressedBlankLines();
    clearPending();
  };
  // `hiddenTo` is keyBlocks.lineEnd() for this line. The BEGIN line already printed `[REDACTED]` for the block (the
  // shared redaction hides a block with no END to the text's end), so a line inside it prints nothing, and its END line
  // prints only what follows the END, as the whole text redacted at once would.
  // GitLab #2252: what of the line lies inside a block open when it began is body text, and its runs are carried. The
  // BEGIN line's own runs come from redactLine. 353-R1-2: the line joins the block's text, which is counted once, as the
  // whole-text scrub's one value, when its END closes it; a block passing the budget on its own withholds at once. A block
  // that runs to the stream's end prints nothing more, so nothing is carried from it.
  const carryBlockBody = (whole: string, hiddenTo: number): void => {
    if (hiddenTo === -1) return;
    if (hiddenTo === Infinity && keyBlocks.open() === TO_STREAM_END) {
      blockText = undefined;
      return;
    }
    const inBlock = hiddenTo === Infinity ? whole : whole.slice(0, hiddenTo);
    blockText = (blockText ?? "") + inBlock;
    let fits = carried.addCounted(keyBodyRuns(hiddenTo === Infinity ? inBlock : inBlock.replace(KEY_BODY_END, ""))) && blockText.length <= COVER_BUDGET;
    if (hiddenTo !== Infinity) {
      fits = carried.count(blockText) && fits;
      blockText = undefined;
    }
    if (!fits) withhold(LINES_WITHHELD_BUDGET);
  };
  const emitCompleteLine = (whole: string, hiddenTo: number): void => {
    carryBlockBody(whole, hiddenTo);
    if (hiddenTo === Infinity) return;
    const line = hiddenTo >= 0 ? whole.slice(hiddenTo) : whole;
    if (pendingSecretLabel &&/^["'\s:=]*$/.test(line)) {
      pendingBlankLines = Math.min(pendingBlankLines + 1, 9);
      if (pendingBlankLines <= 8 && pendingContinuations.length + line.length <= maxLineChars) {
        pendingContinuations += line;
        heldRaw += line;
      } else {
        suppressedBlankLines = true;
      }
      return;
    }
    if (hideNextValue && /^["'\s:=]*$/.test(line)) {
      emit(line);
      if (heldRaw.length + line.length <= 2 * maxLineChars) heldRaw += line;
      return;
    }
    // Use the same credential grammar as artifact redaction. Only its unfinished prefix
    // crosses line boundaries; the next line may contain ordinary diagnostic context.
    const raw = pendingPrefix() + line;
    // 353-R2-1, 353-S2-1, 353-R2-2: a value the context held from the line before hides is carried only as the whole text
    // reads it, from the line before joined to this one: an inside value, or a lost piece, never a word that merely follows
    // a trailing label.
    if (heldRaw) followText(heldRaw + line);
    // Redaction adds no space or quote, so the redacted line's first run holds whatever is left of the raw line's first.
    const firstHidden = hideNextValue;
    let cut = 0;
    let safe: string;
    if (firstHidden) {
      safe = redactLine(raw).replace(/^(["'\s:=]*)[^\s"']+/, "$1[REDACTED]");
    } else {
      const redacted = redactLine(raw);
      cut = labelHidden && redacted.startsWith(pendingSecretLabel) ? pendingSecretLabel.length : 0;
      safe = redacted.slice(cut);
    }
    // What prints: `safe`'s stretch of `raw` from `from` to `to`, with the quoted values hidden too (461-S1-1).
    const extra = [...readQuotedValues(raw), ...wideLineRanges(raw, line), ...(firstHidden ? firstQuotedValue(raw) : [])];
    const printed = (rendered: string, from: number, to: number): string =>
      extra.length === 0 ? rendered : withExtraHidden(rendered, raw.slice(from, to), extra.map(([a, b]) => [a - from, b - from]));
    hideNextValue = false;
    const suppressed = suppressedBlankLines;
    clearPending();
    const unfinished = unfinishedCredentialLabel(safe);
    if (unfinished >= 0) {
      const label = safe.slice(unfinished);
      emit(raw.endsWith(label) ? printed(safe.slice(0, unfinished), cut, raw.length - label.length) : safe.slice(0, unfinished));
      pendingSecretLabel = label;
    } else {
      emit(printed(safe, cut, raw.length));
      if (unfinishedCredentialLabel(raw) >= 0) {
        const before = redactSecretsWith(raw, [], false);
        const label = unfinishedCredentialLabel(before);
        if (label >= 0) {
          pendingSecretLabel = before.slice(label);
          labelHidden = true;
        } else {
          hideNextValue = true;
        }
      }
    }
    heldRaw = pendingSecretLabel || hideNextValue ? raw : "";
    if (suppressed) emit("[diagnostic blank continuation exceeded retained bounds; extra continuation lines suppressed]\n");
  };

  // GitLab #2495, 461-S1-1: the redactor runs main's rules (the quoted-value pass off), so every decision it makes from a
  // redaction (which label it holds for the next line, whether the next line's first value is hidden, what it carries)
  // is main's; the quoted values are then hidden as well in what it prints (`printed`, below). With the pass on, a quoted
  // value that swallowed a label ending a line (`token=\"password`) dropped the label main held, and a value two lines
  // on printed (`token=\"password\nAuthorization\n<value>`).
  const writeLines = (chunk: string): void => {
    let offset = 0;
    while (offset < chunk.length && !withheld()) {
      const newline = chunk.indexOf("\n", offset);
      const end = newline === -1 ? chunk.length : newline;
      const segment = chunk.slice(offset, end);
      keyBlocks.feed(segment);
      if (!discardingLongLine) {
        if (buffered.length + segment.length > maxLineChars) {
          longLine = buffered + segment;
          longLineLabel = pendingPrefix();
          longLineHeld = pendingSecretLabel !== "" || hideNextValue;
          longLineHeldRaw = heldRaw;
          buffered = "";
          discardingLongLine = true;
          flushPending();
          suppressLongLine();
        } else {
          buffered += segment;
        }
      } else if (longLine !== undefined) {
        longLine += segment;
      } else if (!mayCarry) {
        mayCarryKeep += segment;
      }
      if (longLine !== undefined && longLine.length > COVER_BUDGET) {
        mayCarryKeep = longLine;
        longLine = undefined;
      }
      if (longLine === undefined && !mayCarry && mayCarryKeep) {
        mayCarry = MAY_CARRY.test(mayCarryKeep);
        mayCarryKeep = mayCarryKeep.slice(-("authorization".length - 1));
      }
      if (newline === -1) return;
      const hiddenTo = keyBlocks.lineEnd();
      if (!discardingLongLine) {
        emitCompleteLine(`${buffered}\n`, hiddenTo);
      } else if (longLine !== undefined) {
        // Read for what it carries, with the label held before it, and not printed. A label it ends in is held for the
        // next line as a printed line's is (it printed the next line's value on main), and cut from that output.
        carryBlockBody(`${longLine}\n`, hiddenTo);
        if (hiddenTo === -1 && longLineHeldRaw && !withheld()) followText(`${longLineHeldRaw}${longLine}\n`);
        if (hiddenTo !== Infinity && !withheld()) {
          const raw = hiddenTo === -1 ? `${longLineLabel}${longLine}\n` : `${longLine}\n`.slice(hiddenTo);
          const safe = redactLine(raw);
          const label = unfinishedCredentialLabel(safe);
          if (label >= 0) {
            pendingSecretLabel = safe.slice(label);
            labelHidden = true;
          } else {
            hideNextValue = unfinishedCredentialLabel(raw) >= 0;
          }
          heldRaw = pendingSecretLabel || hideNextValue ? raw : "";
        }
      } else if ((mayCarry || longLineHeld || hiddenTo !== -1 || keyBlocks.begun() !== begunAtLineStart) && keyBlocks.open() !== TO_STREAM_END) {
        // 353-S1-1: a label held from the line before reads this line's first value, which is not known either.
        withhold(LINES_WITHHELD_LONG_LINE);
      }
      begunAtLineStart = keyBlocks.begun();
      longLine = undefined;
      longLineLabel = "";
      longLineHeld = false;
      longLineHeldRaw = "";
      mayCarry = false;
      mayCarryKeep = "";
      buffered = "";
      discardingLongLine = false;
      offset = newline + 1;
    }
  };
  const endLines = (): void => {
    if (withheld()) return;
    const hiddenTo = keyBlocks.lineEnd();
    if (buffered) emitCompleteLine(buffered, hiddenTo);
    flushPending();
    buffered = "";
    discardingLongLine = false;
    longLine = undefined;
  };
  return {
    write: (chunk: string): void => withoutQuotedPass(() => writeLines(chunk)),
    end: (): void => withoutQuotedPass(endLines),
  };
}

// `rendered` (a redaction of `text`) with the characters `ranges` cover hidden as well, as withAlsoHidden joins them, and
// a final line break kept when both end in one. Unchanged when no range covers a character. With `keepLineBreaks` (GitLab
// #2756's ranges, which never cover a line break) every line break `rendered` shows stays, so it keeps its lines.
function withExtraHidden(rendered: string, text: string, ranges: readonly [number, number][], keepLineBreaks = false): string {
  const depth = new Int32Array(text.length + 1);
  let any = false;
  for (const [from, to] of ranges) {
    const [a, b] = [Math.max(0, from), Math.min(text.length, to)];
    if (a >= b) continue;
    depth[a] = depth[a]! + 1;
    depth[b] = depth[b]! - 1;
    any = true;
  }
  if (!any) return rendered;
  const keep = text.endsWith("\n") && rendered.endsWith("\n") ? 1 : 0;
  const body = text.length - keep;
  const mask = new Uint8Array(body);
  for (let i = 0, open = 0; i < body; i++) mask[i] = (open += depth[i]!) > 0 ? 1 : 0;
  const shown = rendered.slice(0, rendered.length - keep);
  return withAlsoHidden(shown, text.slice(0, body), mask, shown, keepLineBreaks) + (keep ? "\n" : "");
}

// GitLab #2495: the line after a label hidden inside a value hides its first value (hideNextValue); one that opens with a
// quote runs to its closing quote or the line's end, as quotedValueRanges reads a quoted value.
function firstQuotedValue(line: string): [number, number][] {
  const lead = /^["'\s:=]*/.exec(line)![0];
  const quote = lead.at(-1);
  if (quote !== '"' && quote !== "'") return [];
  let end = line.indexOf(quote, lead.length);
  while (end > 0 && line[end - 1] === "\\") end = line.indexOf(quote, end + 1);
  const lineEnd = line.indexOf("\n", lead.length);
  end = Math.min(end < 0 ? line.length : end, lineEnd < 0 ? line.length : lineEnd);
  return end > lead.length ? [[lead.length, end]] : [];
}
