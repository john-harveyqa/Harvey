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

// A path names a credential as a name in the code does, less what is ordinary in paths: `passes` (compiler passes), a
// part that only starts with `token` (`tokenizer`), and `token` before a rate-limiter word (`token-bucket`). `token`
// and `tokens` otherwise count wherever they stand (`tokens.ts`, `api-token.ts`, `token-create-dialog.tsx`), because
// a design-token file is far rarer than an API-token one. GitLab #2434.
const TOKEN_LIMITER_WORDS = new Set(["bucket", "limiter"]);
const CREDENTIAL_PATH_PREFIX = /^(?:secret|pwd|auth(?!or|ent))/;
export function credentialPathName(path: string): boolean {
  const segments = path.split(/[\\/.]/).flatMap(segmentsOf);
  return segments.some((seg, j) => {
    if (seg === "token" || seg === "tokens") return !TOKEN_LIMITER_WORDS.has(segments[j + 1] ?? "");
    if (seg === "passes") return false;
    return CREDENTIAL_SEGMENTS.has(seg) || ((seg === "key" || seg === "keys") && KEY_QUALIFIERS.has(segments[j - 1] ?? "")) || CREDENTIAL_SUFFIX.test(seg) || CREDENTIAL_PATH_PREFIX.test(seg);
  });
}
