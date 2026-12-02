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

// A path names a credential as a name in the code does, less the words that are ordinary in paths and that #2434 names:
// a path part that STARTS with `passes` (compiler passes), tokenize, tokenizer(s), tokenized or tokenizing (and the `s`
// spelling), or `token` run into `bucket` or `limiter` (`token-bucket`, `tokenbucket`), the second word taken inside
// that one part. A credential word before them (`api-token-bucket.ts`, `refresh-token-limiter.ts`) keeps the part
// credential-named, and so does every other `token` part, run together or not (`tokens.ts`, `tokenstore.go`,
// `tokenization/vault.ts`). GitLab #2434.
const CREDENTIAL_PATH_PREFIX = /^(?:secret|token|pwd|auth(?!or|ent))/;
const ORDINARY_TOKEN_START = /^token(?:(?:iz|is)(?:e|ers?|ed|ing)$|bucket|limiter)/;
const TOKEN_LIMITER_WORDS = new Set(["bucket", "limiter"]);
export function credentialPathName(path: string): boolean {
  const flat: string[] = [];
  return path.split(/[\\/]/).map(segmentsOf).some((segments) => {
    const from = flat.length;
    // The ordinary start is taken off the part's first segment, and what is left of it is read as any segment is, so a
    // credential word that ends the run-together part (`tokenbucketsecret`) or qualifies the next one (`tokenbucketapi_key`)
    // still counts. A plural start (`tokenbucketsecrets`, `tokenbuckets`) is read both ways: with its `s` taken off too,
    // and as the singular start followed by a word that begins with `s`.
    const firsts: string[] = [segments[0] ?? ""];
    const first = segments[0] ?? "";
    if (first === "passes" || (first === "token" && TOKEN_LIMITER_WORDS.has(segments[1] ?? ""))) firsts[0] = "";
    else {
      const start = ORDINARY_TOKEN_START.exec(first);
      if (start !== null) {
        const rest = first.slice(start[0].length);
        firsts[0] = rest;
        if (rest.startsWith("s") && /^token(?:bucket|limiter)$/.test(start[0])) firsts.push(rest.slice(1));
      }
    }
    flat.push(firsts[0]!, ...segments.slice(1));
    return firsts.some((head) => {
      const read = [head, ...segments.slice(1)];
      return read.some((seg, k) => CREDENTIAL_SEGMENTS.has(seg) || ((seg === "key" || seg === "keys") && KEY_QUALIFIERS.has((k === 0 ? flat[from - 1] : read[k - 1]) ?? "")) || CREDENTIAL_SUFFIX.test(seg) || CREDENTIAL_PATH_PREFIX.test(seg));
    });
  });
}
