// Which text names a file path on a machine, and the client report's rule for document metadata (GitLab #3416). A leaf
// module: the renderers load it, and src/sample-report.ts, which imports the renderer, reads its roots from here.

/** The roots the public sample is refused for (src/sample-report.ts, layer 1). */
export const MACHINE_ROOTS: readonly { name: string; pattern: RegExp }[] = [
  { name: "macOS user home", pattern: /\/Users\// },
  { name: "Linux user home", pattern: /\/home\// },
  { name: "root's home", pattern: /\/root\// },
  { name: "macOS private root", pattern: /\/private\// },
  { name: "macOS per-user temporary directory", pattern: /\/var\/folders\// },
  { name: "system temporary directory", pattern: /\/tmp\// },
  { name: "variable temporary directory", pattern: /\/var\/tmp\// },
  { name: "opt", pattern: /\/opt\// },
  { name: "srv", pattern: /\/srv\// },
  { name: "mnt", pattern: /\/mnt\// },
  { name: "external volume", pattern: /\/Volumes\// },
  { name: "workspace", pattern: /\/workspace\// },
  { name: "CI builds root", pattern: /\/builds\// },
  { name: "CI runner root", pattern: /\/runner\// },
  { name: "actions runner", pattern: /\/actions-runner\// },
  { name: "GitHub workspace", pattern: /\/github\/workspace(?![\w.-])/ },
  { name: "GitHub container workspace", pattern: /\/__w\// },
  { name: "Windows drive", pattern: /(?<![A-Za-z0-9])[A-Za-z]:\// },
  { name: "UNC share", pattern: /(?<![:/\w])\/\/[\w$-]+\/[\w$-]+/ },
  { name: "file URL", pattern: /\bfile:\/{1,3}/i },
  { name: "tilde home", pattern: /(?<![\w.])~(?:[A-Za-z_][\w.-]*)?\// },
  { name: "home variable", pattern: /(?:\$\{?|%)(?:HOME|USERPROFILE|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|TMPDIR)\}?%?\//i },
];
/** All roots in one pattern per case rule, so most strings are cleared by two tests, not one per root. */
const ANY_ROOT: readonly RegExp[] = ["", "i"].map((flags) => new RegExp(MACHINE_ROOTS.filter((root) => root.pattern.flags === flags).map((root) => `(?:${root.pattern.source})`).join("|"), flags));
/** Text with its percent-encoded slashes, backslashes and percent signs decoded until nothing changes, so a double encoding (`%252F`) is read too (168-S2-1). */
export function decodedSlashes(text: string): string {
  let out = text;
  for (let pass = 0; pass < 8; pass += 1) {
    const next = out.replace(/%(25|2f|5c)/gi, (_match, code: string) => ({ "25": "%", "2f": "/", "5c": "\\" })[code.toLowerCase()]!);
    if (next === out) break;
    out = next;
  }
  return out;
}
/** Text as the root patterns read it: slashes forward, percent-encoded slashes decoded to a fixed point, JSON-escaped slashes decoded. */
export const forwardSlashes = (text: string): string => decodedSlashes(text).replace(/\\\//g, "/").replace(/\\/g, "/");


/** The names of the machine roots that text, already read with its slashes forward, carries. */
export const namedMachineRoots = (read: string): string[] => (ANY_ROOT.some((pattern) => pattern.test(read)) ? MACHINE_ROOTS.filter(({ pattern }) => pattern.test(read)).map(({ name }) => name) : []);

// Metadata carries the client's own relative paths, globs, URLs and text the run cleaned itself, and a field wrongly
// withheld costs the client a disclosure. So a form that could be any of those prints: a directory root counts only where
// an absolute path starts, unlike the public sample's refusal above; Harvey's own placeholders are a start of nothing; a
// bare `~/` is the home folder already hidden (src/terminal-text.ts homeAsTilde) or a client's import alias; and a climb
// (`../home/x`) is a relative import as often as not.
const PLACEHOLDERS = /<(?:target|checkout|harvey|tmp|repo|home|outside the scanned target|capture artifact)>/g;
const PATH_START = "(?<![\\p{L}\\p{N}._\\-*~@+)\\]}$%/])";
/** Where an account folder also starts: after markdown emphasis, a mount or drive prefix, a flag, or a scheme. */
const ACCOUNT_PATTERNS: readonly RegExp[] = [
  // `**` counts only closed again, and never for `/home/`: `**/Users/**` and `**/home/x` are globs.
  /(?<![\p{L}\p{N}./\-*_])\*\*\/Users\/[^\s*]*[^\s*/]\*\*(?![\p{L}\p{N}/])/u,
  /(?<![\p{L}\p{N}./\-*_])_+\/(?:Users|home)\/(?!\*)/u,
  new RegExp(`${PATH_START}/(?:(?:cygdrive/)?[a-z]/Users|host_mnt/(?:[a-z]/)?Users|export/home)/`, "u"),
  /(?<=(?:^|[\s"'=(])-{1,2}[A-Za-z])\/(?:Users|home)\//,
  // `file://localhost/` is the file URL root above; any other scheme's `localhost` is a web server.
  /\b[a-z][a-z0-9+.-]{0,30}:\/\/(?:file)?\/Users\//,
  /(?:\bvscode(?:-insiders)?:\/\/file|\/@fs)\/(?:Users|home)\//,
];
const TILDE_ACCOUNT = /(?<![\w.])~[A-Za-z_][\w.-]*\//;
const METADATA_PATTERNS: readonly RegExp[] = [
  ...MACHINE_ROOTS.filter(({ name }) => name !== "UNC share" && name !== "tilde home").map(({ pattern }) => (pattern.source.startsWith("\\/") ? new RegExp(PATH_START + pattern.source, `${pattern.flags}u`) : pattern)),
  // System directories the roots leave out and the effectiveness section takes out of its text.
  new RegExp(`${PATH_START}/(?:System/Volumes|var|etc|usr)/`, "u"),
  // macOS and Linux directories, in a shape no application route takes.
  new RegExp(`${PATH_START}/(?:run/user/\\d+/|Library/(?:Application Support|Caches|Developer|Frameworks|Logs|Preferences)/|Applications/[^/\\n]*\\.app\\b)`, "u"),
  TILDE_ACCOUNT,
  ...ACCOUNT_PATTERNS,
];
// Shares are read with their slashes as written: turned forward, an escaped regular expression (`\\d\\s`) reads as one.
// A host with dots counts in the backslash form alone, since `//cdn.example.com/lib.js` is a URL.
const SHARE_PATTERNS: readonly RegExp[] = [
  /(?<![:/\\\w])\/\/[\w$-]+\/[\w$-]+/,
  /(?<![:/\\\w])\\\\[\w$-]{2,}(?:\.[\w$-]+)*\\[\w$-]+/,
];

export function namesMachinePath(text: string): boolean {
  const written = decodedSlashes(text).replace(PLACEHOLDERS, "xx");
  const read = forwardSlashes(written);
  return METADATA_PATTERNS.some((pattern) => pattern.test(read)) || SHARE_PATTERNS.some((pattern) => pattern.test(written));
}

export const WITHHELD_META_TEXT = "[withheld: this text holds what reads as a machine file path]";

// A scope limitation opens with what it is about (`M4 (.): `); that stays, so the reader knows what was limited.
const LIMITATION_SUBJECT = /^(?:Engine: )?(?:M(?:10|[1-9])(?: \([^()\n]*\))?|Source configuration [^:\n]*): /;
const withheldText = (value: string): string => {
  const subject = LIMITATION_SUBJECT.exec(value)?.[0] ?? "";
  return (namesMachinePath(subject) ? "" : subject) + WITHHELD_META_TEXT;
};

/** What the operator is told: the report is a copy, and the files the run or the render wrote still hold the text. */
export function withheldNotice(withheld: readonly string[]): string {
  const generated = withheld.some((at) => /(?:^|\.)auditContext\./.test(at));
  return `${withheld.join(", ")} (reads as a machine file path). The findings JSON, the coverage ledger and findings.report.json still hold the original text; do not hand them on unchecked. ${generated ? "The run wrote the auditContext text. " : ""}Reword any field you wrote and render again.`;
}

// The policy for text outside `meta` and `auditContext` (GitLab #3536). It is in this one block:
//   - approved legal terms and ids are never edited: admission refuses the document and names the field
//     (machinePathRefusals);
//   - the sealed records (readiness, its comparison's receipts, built-bundle evidence) are printed as recorded: their
//     digests bind the exact text, and an executed readiness run records its working folders there;
//   - quotes of the client's own source and lockfiles (SOURCE_QUOTES) are printed as read;
//   - copies of the audit context in the comparison (AUDIT_CONTEXT_COPIES) follow the metadata rule, whole field;
//   - every other string has the path alone replaced by WITHHELD_PATH, and is replaced whole if a path is still read in it.
// What counts as a path here is narrower than in metadata: finding text quotes the client's code, where `/etc/passwd`,
// `/tmp/upload`, a container's `/home/node/app` and a `/users/[id]` route are the client's own content.
export const WITHHELD_PATH = "[machine path withheld]";

const SOURCE_QUOTES = new Set(["sourceSnippet", "taintTrace", "dependencyRangeEvidence", "dependencyMetadataEvidence", "dependencyReviewQueue", "suggestedFix"]);
const ID_KEYS = new Set(["id", "findingId", "findingIds", "sourceFindingIds"]);
const AUDIT_CONTEXT_COPIES = /^(?:baseline\.comparison\.limitations|baseline\.(?:resolved|unresolved)\.\d+\.baselineReason|findings\.\d+\.baselineReason)(?:\.|$)/;

const NAME = "[\\p{L}\\p{N}_][^\\s\\\\/\\[\\]{}<>:*?\"'`|$#]*";
const SEP = "[\\\\/]+";
const SERVICE_HOMES = "node|app|appuser|nextjs|bun|deno|vscode|web|www-data|nonroot";
const HOME_MARKER = "(?:\\.[\\w]|(?:Documents|Desktop|Downloads|Projects?|projects?|work|repos?|code|dev|git|src|workspace|tmp|clients?|audits?)(?![\\w-])|[^\\s/\"'`]*\\.(?:[cm]?[jt]sx?|json|ya?ml|toml|md|txt|log|sql|py|sh|env|lock)(?!\\w))";
const PATH_STARTS = [
  // A macOS or Windows account folder, with the mounts and URL schemes that lead into one.
  `(?:(?:file|vscode(?:-insiders)?):\\/\\/(?:localhost|file)?)?(?:[A-Za-z]:${SEP}[Uu]sers|(?:\\/(?:mnt|cygdrive)\\/[a-z]|\\/host_mnt(?:\\/[a-z])?|\\/[a-z](?=\\/Users\\/)|\\/System\\/Volumes\\/Data|\\/Volumes\\/[^\\\\/\\n"'\`]+|\\/export)?${SEP}Users)${SEP}(?!Shared(?![\\w-]))${NAME}`,
  "(?:file:\\/\\/)?\\/(?:private\\/)?var\\/folders(?=\\/)",
  "(?:file:\\/\\/)?\\/private\\/(?:tmp|var)(?=\\/)",
  // The accounts Harvey's own cloud sessions and runners use.
  "(?:file:\\/\\/)?\\/home\\/(?:user|runner)(?=\\/)",
  // Any other Linux account only where what follows reads as files: `/home/settings` is a route.
  `(?:file:\\/\\/)?\\/home\\/(?!(?:${SERVICE_HOMES})(?![\\w.-]))${NAME}(?=(?:\\/[^\\s\\/"'\`]+)*?\\/${HOME_MARKER})`,
  // Harvey's own temporary and checkout folders, which it names `harvey...`.
  "\\/(?:tmp|root|workspace|builds|opt|srv)(?=(?:\\/[^\\s\\/\"'`]+)*?\\/\\.?[Hh]arvey)",
];
const BEFORE_PATH = "(?:(?<![\\p{L}\\p{N}.\\-@+)\\]}$%/\\\\])|(?<=(?:^|\\s)-{1,2}[A-Za-z]))";
const operatorPathStart = (): RegExp => new RegExp(`${BEFORE_PATH}(?:${PATH_STARTS.join("|")})`, "gu");
const MIGHT_NAME_ONE = /users|home|folders|private|harvey|%2f|%5c/i;

/** Whether text outside the metadata names a folder of the machine that ran the audit. */
export const namesOperatorPath = (text: string): boolean => MIGHT_NAME_ONE.test(text) && operatorPathStart().test(forwardSlashes(text).replace(PLACEHOLDERS, "xx"));

const TOKEN = "[^\\s\"'`<>|]";
const WORD = "[^\\s\"'`<>|\\\\/:]+";
// A folder name with a space in it: a few words, then a separator. A path that already ends in a file name ends there.
const SPACED_REST = new RegExp(`^(?: +${WORD}){0,3}? +${WORD}[\\\\/]${TOKEN}*`);
const FILE_END = /\.\w{1,8}(?::\d+){0,2}[.,;:!?)\]}]*$/;

/** Where the path that starts at `from` (its prefix ending at `to`) ends. Where that is in doubt it takes more. */
function pathEnd(text: string, from: number, to: number): number {
  const quote = text[from - 1];
  if (quote === '"' || quote === "'" || quote === "`") {
    for (let at = text.indexOf(quote, to); at !== -1 && !text.slice(to, at).includes("\n"); at = text.indexOf(quote, at + 1)) {
      if (!/\p{L}/u.test(text[at + 1] ?? "")) return at;
    }
  }
  let end = to + new RegExp(`^${TOKEN}*`).exec(text.slice(to))![0].length;
  for (let more = SPACED_REST.exec(text.slice(end)); more && !FILE_END.test(text.slice(from, end)); more = SPACED_REST.exec(text.slice(end))) end += more[0].length;
  // `/Users/Jane Doe` with nothing after it: the surname goes with the account.
  if (end === to) end += /^(?: \p{Lu}[\p{L}'-]*){0,2}/u.exec(text.slice(end))![0].length;
  return from + text.slice(from, end).replace(/[.,;:!?)\]}]+$/, "").replace(/(?::\d+){1,2}$/, "").length;
}

/** `text` with each path inside one of `treeRoots` written from that root, and each other machine path replaced. */
function withheldSpans(text: string, key: string, treeRoots: readonly string[]): string {
  let out = text;
  for (const root of treeRoots.map((each) => each.replace(/[\\/]+$/, "")).filter((each) => namesOperatorPath(`${each}/x.ts`)).sort((a, b) => b.length - a.length)) {
    out = out.split(`${root}/`).join("");
  }
  if (!namesOperatorPath(out)) return out;
  const pattern = operatorPathStart();
  let next = "";
  let from = 0;
  for (let match = pattern.exec(out); match; match = pattern.exec(out)) {
    const end = pathEnd(out, match.index, match.index + match[0].length);
    // A location tells the client which file: its name stays, its folders do not.
    const file = key === "location" ? /[\\/]([^\\/\s]+\.\w{1,8})$/.exec(out.slice(match.index, end))?.[1] : undefined;
    next += out.slice(from, match.index) + WITHHELD_PATH + (file ? `/${file}` : "");
    from = end;
    pattern.lastIndex = Math.max(end, match.index + 1);
  }
  next += out.slice(from);
  return namesOperatorPath(next) ? WITHHELD_META_TEXT : next;
}

/** The fields admission refuses a document for: text Harvey does not edit, holding a machine path. */
export function machinePathRefusals(input: unknown): string[] {
  const source = input as { legalTerms?: unknown; findings?: unknown; fixHandoff?: unknown; residualScope?: unknown; baseline?: unknown };
  const refused: string[] = [];
  const visit = (value: unknown, at: string, key: string, wanted: (text: string, key: string) => boolean): void => {
    if (typeof value === "string") { if (wanted(value, key)) refused.push(at); return; }
    if (value === null || typeof value !== "object") return;
    for (const [name, entry] of Object.entries(value)) if (!SOURCE_QUOTES.has(name)) visit(entry, `${at}.${name}`, Array.isArray(value) ? key : name, wanted);
  };
  // Approved terms are printed exactly or not at all, so they take the wider metadata rule.
  visit(source.legalTerms, "legalTerms", "legalTerms", namesMachinePath);
  for (const name of ["findings", "fixHandoff", "residualScope", "baseline"] as const) visit(source[name], name, name, (text, key) => ID_KEYS.has(key) && namesOperatorPath(text));
  return refused.map((at) => `${at}: holds a machine file path, and this field is not edited for the report. Correct it in the source document.`);
}

/**
 * The document as a client renderer or exporter may read it. Under `meta`, `auditContext` and `baseline.priorLabel` (and
 * the copies of the label and of the audit context in the comparison), a string that names a machine path is replaced
 * whole: where a path ends inside that prose is not knowable (src/client-path-text.ts). Elsewhere the policy above
 * applies. `withheld` names each changed field. With nothing to change, `document` is the input itself.
 */
export function withholdReportMachinePaths<T>(input: T, { treeRoots = [] }: { treeRoots?: readonly string[] } = {}): { document: T; withheld: string[] } {
  const withheld: string[] = [];
  const label = (input as { baseline?: { priorLabel?: unknown } }).baseline?.priorLabel;
  const labelWithheld = typeof label === "string" && namesMachinePath(label);
  const whole = (value: string): string => {
    const from = /^(?:Prior|Current) audit: /.exec(value)?.[0] ?? "";
    return namesMachinePath(value) ? from + withheldText(value.slice(from.length)) : value;
  };
  const clean = (value: unknown, at: string, key: string): unknown => {
    if (typeof value === "string") {
      let next = value;
      if (/^(?:meta|auditContext)(?:\.|$)/.test(at) || at === "baseline.priorLabel" || AUDIT_CONTEXT_COPIES.test(at) || (labelWithheld && value === label)) next = whole(value);
      else if (!ID_KEYS.has(key)) next = withheldSpans(value, key, treeRoots);
      if (next !== value) withheld.push(at);
      return next;
    }
    if (value === null || typeof value !== "object") return value;
    const array = Array.isArray(value);
    const entries = Object.entries(value).map(([name, entry]) => [name, entry, SOURCE_QUOTES.has(name) || /^(?:legalTerms|readiness|readinessDiff|builtBundle)$/.test(at ? "" : name) ? entry : clean(entry, at ? `${at}.${name}` : name, array ? key : name)] as const);
    if (entries.every(([, before, after]) => before === after)) return value;
    return array ? entries.map(([, , after]) => after) : Object.fromEntries(entries.map(([name, , after]) => [name, after]));
  };
  let document = clean(input, "", "") as T;
  // The readiness comparison is recomputed from its own inputs when it is checked, so only the two texts it takes from
  // the audits are changed, everywhere it repeats them.
  const diff = (input as { readinessDiff?: { continuity?: { reason?: unknown } } }).readinessDiff;
  const copies = [diff?.continuity?.reason, label].filter((text): text is string => typeof text === "string" && namesMachinePath(text));
  if (diff && copies.length) {
    let changed = false;
    const replace = (value: unknown): unknown => {
      if (typeof value === "string") {
        const next = copies.reduce((text, copy) => text.split(copy).join(withheldText(copy)), value);
        changed ||= next !== value;
        return next;
      }
      if (value === null || typeof value !== "object") return value;
      return Array.isArray(value) ? value.map(replace) : Object.fromEntries(Object.entries(value).map(([name, entry]) => [name, name === "previousDelivery" ? entry : replace(entry)]));
    };
    const readinessDiff = replace(diff);
    if (changed) { withheld.push("readinessDiff"); document = { ...document, readinessDiff }; }
  }
  return { document, withheld };
}
