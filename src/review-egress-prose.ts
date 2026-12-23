// What the public-egress check (`publishable`, src/review-threads-github.ts) may read as prose
// (GitLab #3355). Six reviewer verdicts holding no credential were refused in one night, and each was
// reworded by hand, so the posted text was no longer the reviewer's own.
//
// The rule for everything here: text is excused only where the shape itself leaves no room for a
// secret (a closed list of placeholders and words, or an identifier whose alphabet rules out a random
// token). Anything else stays refused, and a person may lift a context rule for one named phrase,
// which is recorded in what is posted.

// Every word a placeholder may be made of: `<token>`, `<your-api-key>`, `{id_token}`. A closed list,
// because `<hunter2>` has the same brackets and is not a placeholder.
const SLOT = "(?:your|my|the|a|api|access|auth|service|role|anon|session|client|refresh|id|token|key|secret|password|credentials?|jwt|value|redacted|placeholder|here)";
const SLOTS = `${SLOT}(?:[-_ ]${SLOT}){0,5}`;
const PLACEHOLDER = `(?:<${SLOTS}>|\\{${SLOTS}\\}|\\.\\.\\.|…|\\*{3,}|\\[(?:REDACTED|redacted|hidden)\\])`;
// The construct ends its line, or is closed by a quote, backtick or bracket. Text that runs on after a
// placeholder might be its value, so it is read as before.
// One to three closing marks, so the `'"` of a quoted header inside a quoted string still counts.
const CLOSER = "[`\"')\\]]{1,3}(?:$|[\\s.,;:)\\]}])";
// The next line may not be indented: that would fold into the header.
const CLOSED = `(?=[.,;:]?(?:$|\\r?\\n(?![ \\t]))|${CLOSER})`;
const NAME = "[A-Za-z][\\w.-]{0,60}";

// Group 1 of each is what gets blanked: the operator and what follows, never the name in front of it,
// so a name that is itself a key-shaped run is still read.
const PROSE: readonly RegExp[] = [
  // An example request header: name, colon, scheme word and a placeholder. Without the scheme word a
  // placeholder after a name stays refused, as it has since pull request 519's review.
  new RegExp(`(?<![\\w.-])(?:Proxy-)?Authorization([ \\t]?:[ \\t]*(?:Bearer|Basic|Token|Digest)[ \\t]+${PLACEHOLDER})${CLOSED}`, "dgi"),
  // A query parameter with no value: `?token=`, `&api_key=`.
  new RegExp(`(?<=[?&])${NAME}(=)(?=$|\\r?\\n(?![ \\t])|&${NAME}=|${CLOSER})`, "dg"),
  // `access_token= parameter`: the word after the equals sign says what the thing is.
  new RegExp(`(?<![\\w.-])${NAME}(=)(?=[ \\t]+(?:query[ \\t]+)?(?:parameters?|params?)(?![\\w-]))`, "dg"),
  // `secret redaction`, `secret: prefixes, JWT, PEM`: a credential word followed by a word about handling one.
  /(?<![A-Za-z])(?:secrets?|tokens?|passwords?|bearer|api[_-]?keys?)((?::[ \t]+|[ \t]+)(?:redaction|detection|scanning|scrubbing|rotation|handling|prefixes|patterns|exposure|disclosure|comparison|validation|management|material))(?![\w-])(?![ \t]*[:=])(?=$|[\r\n.,;:)\]`"']|[ \t]+[A-Za-z(])/dgi,
];

// `the first pass: "every criterion is met"`: a review pass and a quoted sentence of plain words, at
// least four of them and one a function word. `auth: { pass: "..." }` names no review pass.
const REVIEW_PASS = /(?<![\w-])(?:the|a|defect|security|acceptance|confirm|confirmation|review|first|second|third)[ \t]+pass(:[ \t]*(["'`])((?:(?:[A-Za-z]{1,24}(?:[-'][A-Za-z]{1,24}){0,3}|\d{1,4})[,;]?[ \t]+){3,60}[A-Za-z]{1,24}(?:[-'][A-Za-z]{1,24}){0,3}[.!?]?)\2)(?![\w+])/dgi;
const FUNCTION_WORD = /(?:^|\s)(?:is|are|was|were|the|of|to|and|not|no|every|all|with|that|when)(?:\s|$)/i;

/**
 * `text` with each provably valueless construct blanked, at the same length so offsets still line up.
 * Only the rules that judge text by the words around it read this; the rules that judge a run by its
 * own shape read the text as written.
 */
export function blankProse(text: string): string {
  const spans: [number, number][] = [];
  for (const re of PROSE) for (const m of text.matchAll(re)) spans.push([...m.indices![1]!]);
  for (const m of text.matchAll(REVIEW_PASS)) if (FUNCTION_WORD.test(m[3]!)) spans.push([...m.indices![1]!]);
  let out = text;
  for (const [from, to] of spans) out = out.slice(0, from) + ".".repeat(to - from) + out.slice(to);
  return out;
}

// An answer-key row id (`P-SECRET-ROUTE-CONFIG-NUXT-SERVER-NOCONFIG-LOW`): capitals in words of
// unequal length, joined by hyphens, with at most two short letter-and-digit codes. base64 and
// base64url draw on lower case too, so a random token of 32 has no lower-case letter about once in ten
// million, before the segment rules are asked; a grouped key code has segments of one length.
const ID_WORD = /^[A-Z]{1,16}$/;
const ID_CODE = /^(?:[A-Z]{1,2}\d{1,3}[A-Z]{0,4}|\d{1,3}[A-Z]{0,2})$/;
export function isCapitalIdentifier(run: string): boolean {
  const parts = run.split("-");
  const codes = parts.filter((p) => !ID_WORD.test(p));
  return parts.length >= 3 && codes.length <= 2 && codes.every((p) => ID_CODE.test(p)) && new Set(parts.map((p) => p.length)).size > 1
    && parts.filter((p) => p.length >= 4 && ID_WORD.test(p) && /[AEIOUY]/.test(p)).length >= 2;
}

/** A person's decision that named phrases are prose. `by` is recorded with each phrase in the posted text. */
export interface EgressOverride { by: string; phrases: readonly string[] }

/** `--allow-phrase` (repeatable) with `--allowed-by`, as both review CLIs read them. */
export function overrideFromArgv(argv: readonly string[]): EgressOverride | undefined {
  const values = (flag: string): string[] => argv.flatMap((token, i) => (token === flag && argv[i + 1] !== undefined ? [argv[i + 1]!] : []));
  const phrases = values("--allow-phrase");
  const [by] = values("--allowed-by");
  if ((phrases.length > 0) !== (by !== undefined)) throw new Error("--allow-phrase and --allowed-by go together: the post records who released which words");
  return by === undefined ? undefined : { by, phrases };
}

// Shapes no override lifts: a provider key prefix with a body, a JWT, a PEM private-key marker.
const NEVER_LIFTED = /(?<![A-Za-z0-9])(?:(?:sk-|sk_live_|sk_test_|rk_live_|rk_test_|whsec_|sb_secret_|gh[pousr]_|github_pat_|gl(?:pat|dt|rt|ptt|cbt|imt|ft|oas|soat|agent)-|xox[abeoprs]-|xapp-|npm_|AKIA|ASIA|AIza|SG\.|AGE-SECRET-KEY-)[A-Za-z0-9_.-]{8,}|eyJ[A-Za-z0-9_-]{8,})|-----BEGIN [A-Z0-9 ]*PRIVATE KEY/;
export const holdsKnownCredential = (text: string): boolean => NEVER_LIFTED.test(text);

// A word as people and code write it, or a short code, a small number or a git sha. A run that mixes
// letters and digits past five characters is what a password looks like, so it is not prose.
const PROSE_WORD = /^(?:[a-z]+|[A-Z]?[a-z]{2,}|[A-Z]{2,}|[A-Z])(?:[A-Z][a-z]{2,}|[A-Z]{2,})*$/;
const PROSE_TOKEN = /^(?:[A-Za-z0-9]{1,5}|\d{1,6}|[0-9a-f]{40}|[^A-Za-z0-9]{1,3})$/;
export function readsAsProse(text: string): boolean {
  return text.split(/[\s"'`(){}[\],;:=<>|\\]+/).every((raw) => {
    const token = raw.replace(/^[.!?*_-]+|[.!?*_-]+$/g, "");
    return token === "" || PROSE_TOKEN.test(token) || (token.length < 32 && token.split(/[-_'./]+/).every((part) => PROSE_WORD.test(part) || PROSE_TOKEN.test(part)));
  });
}

/** The lines a post carries for the phrases an override lifted: who said so, and the exact words. */
export function overrideRecord(by: string, phrases: readonly string[]): string {
  return [...new Set(phrases)].map((p) => `EGRESS OVERRIDE by ${by}: the publish check was told this phrase is prose: ${JSON.stringify(p)}`).join("\n");
}
