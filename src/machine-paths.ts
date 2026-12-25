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

/** What the operator is told: the run wrote the audit-context text, so there is nothing of theirs to reword there. */
export function withheldNotice(withheld: readonly string[]): string {
  const generated = withheld.some((at) => /(?:^|\.)auditContext\./.test(at));
  return `${withheld.join(", ")} (reads as a machine file path). ${generated ? "The run wrote the auditContext text; read the original in the findings JSON and do not hand that file on unchecked. " : ""}Reword any field you wrote and render again.`;
}

/**
 * The document as a client renderer may read it: every string under `meta` and `auditContext`, at any depth and whatever
 * the field is called, and the prior audit's label (`baseline.priorLabel`, built from its metadata) with its copies in the
 * readiness comparison, is replaced whole when it names a machine path. It is never cut: where a path ends inside prose is not knowable
 * (src/client-path-text.ts). `withheld` names each replaced field. With nothing to replace, `document` is the input itself.
 */
export function withholdMetaMachinePaths<T>(input: T): { document: T; withheld: string[] } {
  const withheld: string[] = [];
  const clean = (value: unknown, at: string, wanted: (text: string) => boolean = namesMachinePath): unknown => {
    if (typeof value === "string") {
      if (!wanted(value)) return value;
      withheld.push(at);
      return withheldText(value);
    }
    if (value === null || typeof value !== "object") return value;
    const entries = Object.entries(value).map(([key, entry]) => [key, entry, clean(entry, `${at}.${key}`, wanted)] as const);
    if (entries.every(([, before, after]) => before === after)) return value;
    return Array.isArray(value) ? entries.map(([, , after]) => after) : Object.fromEntries(entries.map(([key, , after]) => [key, after]));
  };
  const source = input as { meta?: unknown; auditContext?: unknown; baseline?: { priorLabel?: unknown }; readinessDiff?: unknown };
  const meta = clean(source.meta, "meta");
  const auditContext = clean(source.auditContext, "auditContext");
  const label = source.baseline?.priorLabel;
  const priorLabel = clean(label, "baseline.priorLabel");
  // The readiness comparison quotes the same label among its provenance, so that exact text goes with it.
  const readinessDiff = priorLabel === label ? source.readinessDiff : clean(source.readinessDiff, "readinessDiff", (text) => text === label);
  if (!withheld.length) return { document: input, withheld };
  return {
    document: {
      ...source,
      ...(source.meta === undefined ? {} : { meta }),
      ...(source.auditContext === undefined ? {} : { auditContext }),
      ...(label === undefined ? {} : { baseline: { ...source.baseline, priorLabel } }),
      ...(source.readinessDiff === undefined ? {} : { readinessDiff }),
    } as T,
    withheld,
  };
}
