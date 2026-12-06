// The credential-name vocabulary the diverged-clone excerpts (src/diverged-clones.ts) and the clone findings' quoted text
// (src/quality-scan.ts, GitLab #2330) both blank a value by, moved here unchanged from src/diverged-clones.ts so the two
// read one list.

// A word's segments, lowercased: split at punctuation, camelCase and acronym boundaries and at the
// edges of digit runs (`members.tenant_id` -> members, tenant, id; `XMLHttp2` -> xml, http, 2).
export function segmentsOf(w: string): string[] {
  return w
    .split(/[^\p{L}\p{N}]+|(?<=\p{Ll})(?=\p{Lu})|(?<=\p{Lu})(?=\p{Lu}\p{Ll})|(?<=\P{N})(?=\p{N})|(?<=\p{N})(?=\P{N})/u)
    .filter(Boolean)
    .map((seg) => seg.toLowerCase());
}

// A credential name, matched by whole segment so `x-api-key`, `Authorization`, `auth_token`, `apiKey`
// and `accessToken` mark a credential and `authenticated`, `author`, `author_id` and `bypass_rls`
// (a role or a column, whose value is the drift to show) do not. Each stem also matches run together
// (CREDENTIAL_SUFFIX), so a stem added here is matched both ways.
const CREDENTIAL_STEMS = [
  "password", "passwd", "pwd", "passphrase", "secret", "token", "credential", "auth", "authorization", "bearer",
  "apikey", "privatekey", "passcode", "passkey",
];
const CREDENTIAL_SEGMENTS = new Set([...CREDENTIAL_STEMS, "pass", "secrets", "tokens", "credentials", "passcodes", "passkeys"]);
const KEY_QUALIFIER_NAMES = ["api", "private", "secret", "access", "signing", "client"];
const KEY_QUALIFIERS = new Set(KEY_QUALIFIER_NAMES);
// A run-together credential name: one segment that ends in a credential stem (`rootpwd`, `dbpasses`,
// `gpgpassphrase`, `dbcredentials`, `rsaprivatekey`, `basicauth`, GitLab #2173) or starts with one
// (`secretkey`, `tokenvalue`, `pwdhash`, `authcode`). A word that only ends in `pass` (`bypass_rls`,
// `compass`) is not one, nor one that starts like `auth` but names a role or a state (`author`,
// `authority`, `authenticated`). Blanking a non-credential costs a reader a value, never a secret.
const CREDENTIAL_SUFFIX = new RegExp(
  `(?:${CREDENTIAL_STEMS.join("|")}|(?:${KEY_QUALIFIER_NAMES.join("|")})key)s?$|(?<!by|com|sur|tres|over|under)pass(?:es)?$`,
);
const CREDENTIAL_PREFIX = /^(?:secret|token|pwd|auth(?!or|ent))/;
export function credentialName(text: string): boolean {
  const segments = segmentsOf(text);
  return segments.some((seg, j) => CREDENTIAL_SEGMENTS.has(seg) || ((seg === "key" || seg === "keys") && KEY_QUALIFIERS.has(segments[j - 1] ?? "")) || CREDENTIAL_SUFFIX.test(seg) || CREDENTIAL_PREFIX.test(seg));
}

// A path names a credential as a name in the code does (credentialName over the whole path, so a `key` still counts beside
// its qualifier across a `/`, a `_` or an empty part), less the words that are ordinary in paths and that #2434 names:
// a path part that STARTS with `passes` (compiler passes), tokenize, tokenizer(s), tokenized or tokenizing (and the `s`
// spelling), or `token` run into `bucket` or `limiter` (`token-bucket`, `tokenbucket`). That start is taken off the part
// and the rest is read as it would be on main, so a credential word that ends or qualifies it (`tokenbucketsecret`,
// `tokenbucketapi_key`) still counts, and so does one before it (`api-token-bucket.ts`). A plural start
// (`tokenbucketsecrets`, `tokenbucketsapi`) is read both ways, with the `s` taken off and kept. Every other `token` part,
// run together or not, is read as on main (`tokens.ts`, `tokenstore.go`, `tokenization/vault.ts`). GitLab #2434.
// GitLab #2459 takes the same step for `secret`: a part whose FIRST word is exactly an ordinary English `secret…` word
// (secretary, secretariat, secretion, secretive, secretly) has that word read as a placeholder, so a credential word beside
// it still counts (`secretary-secret.ts`, `secretary/api/key.ts`) and a run-together form (`secretarykey`, `secretaryapi_key`)
// is read as on main. The list is the host dictionary's (`/usr/share/dict/web2`, MEASURED 2026-12-02: 27 `secret…` entries)
// less `secret` itself, the entries that name a secret in another language or are no ordinary word (`secreta`, `secreto`,
// `secretum`, `secretmonger`), and the entries one letter from a credential spelling, which stay hidden as on main
// (`secrete`, `secretes`, `secreted`, `secreting`: operator ruling 2026-12-02; `secretin`, `secretins`: `secret` + `in`,
// security review 415-S1-1). The plural forms the dictionary lists only as a base are added. Every word is pinned by a
// row in src/clone-evidence.test.ts (ORDINARY_SECRET_WORDS).
const ORDINARY_SECRET_WORD = /^secret(?:agogues?|ar(?:ial|ian|ians|iat|iate|iates|iats|ies|y|yship|yships)|ion(?:al|ary|s)?|itious|ive(?:ly|ness)?|ly|ness|omotor|ors?|ory|age)$/;
const ORDINARY_TOKEN_START = /^token(?:(?:iz|is)(?:e|ers?|ed|ing)$|bucket|limiter)/;
const MOST_PARTS_READ_TWO_WAYS = 6;
/** The ways a path part reads once its ordinary start is taken off: one, or two for a plural start. */
function readingsOfPart(part: string): string[] {
  const segments = segmentsOf(part);
  const first = segments[0] ?? "";
  const rest = segments.slice(1);
  // A placeholder stands where the start was: a word that is no credential and no qualifier.
  const reading = (head: string): string => [head === "" ? "zz" : head, ...rest].join("-");
  if (ORDINARY_SECRET_WORD.test(first)) return [reading("")];
  if (first === "passes" || (first === "token" && (rest[0] === "bucket" || rest[0] === "limiter"))) return [reading("")];
  const start = ORDINARY_TOKEN_START.exec(first);
  if (start === null) return [part];
  const left = first.slice(start[0].length);
  return left.startsWith("s") && /^token(?:bucket|limiter)$/.test(start[0]) ? [reading(left), reading(left.slice(1))] : [reading(left)];
}
/**
 * Whether a path names a credential, by the rule above. The work is the path's length times at most 2^MOST_PARTS_READ_TWO_WAYS
 * readings, with no recursion (a path of thousands of parts is a legal path on Linux, GitLab #2434 412-R6-1), and a path with
 * more parts read two ways than that is read by `credentialName` as written, which hides at least what this does. `meter`
 * counts the parts read and the readings tested.
 */
export function credentialPathName(path: string, meter?: { steps: number }): boolean {
  const readings = path.split(/[\\/]/).map(readingsOfPart);
  const twoWays: number[] = [];
  readings.forEach((ways, at) => { if (ways.length > 1) twoWays.push(at); });
  if (meter !== undefined) meter.steps += readings.length;
  if (twoWays.length > MOST_PARTS_READ_TWO_WAYS) return credentialName(path);
  const chosen = readings.map((ways) => ways[0]!);
  for (let mask = 0; mask < 2 ** twoWays.length; mask++) {
    twoWays.forEach((at, bit) => { chosen[at] = readings[at]![(mask >> bit) & 1]!; });
    if (meter !== undefined) meter.steps++;
    if (credentialName(chosen.join("/"))) return true;
  }
  return false;
}

// GitLab #2488: a dotenv-style JSON file (`.env.json`, `.env.local.json`, `config/.env.production.json`) holds the values a
// `.env` file would, under a name with no credential word in it. It counts as credential-named for the files jscpd did not
// compare (src/scan/duplication.ts lists them: over its limits, or kept out only by the target's .gitignore), and only
// there: the clone rule's own path test (credentialPathName, GitLab #2430) is unchanged.
const DOTENV_JSON = /(?:^|[\\/])\.env(?:\.[^\\/]+)?\.json$/i;
/** Whether a file jscpd did not compare is read for its values as a credential-named file: credentialPathName, or a dotenv-style JSON file. */
export function credentialFileName(path: string): boolean {
  return DOTENV_JSON.test(path) || credentialPathName(path);
}

// GitLab #2498: a plain dotenv file (`.env`, `.env.local`, `config/production.env`). jscpd has no format for it, so it never
// compares one; the listing of the files only the target's own ignore rules keep from jscpd names it as well
// (src/scan/duplication.ts), and its values are read like those of a credential-named file there.
const DOTENV = /(?:^|[\\/])(?:\.env(?:\.[^\\/]+)?|[^\\/]+\.env)$/i;
/** Whether a path is a plain dotenv file: `.env`, `.env.<name>` or `<name>.env`, a dotenv-style JSON file not included. */
export function dotenvFileName(path: string): boolean {
  return DOTENV.test(path) && !DOTENV_JSON.test(path);
}
