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

// System directories the roots above leave out and the effectiveness section takes out of its text; a relative path
// (`src/etc/x`) is not one.
const SYSTEM_DIRECTORY = /(?<![\w.~/-])\/(?:var|etc|usr)\//;

export function namesMachinePath(text: string): boolean {
  const read = forwardSlashes(text);
  return namedMachineRoots(read).length > 0 || SYSTEM_DIRECTORY.test(read);
}

export const WITHHELD_META_TEXT = "[withheld: this text holds what reads as a machine file path]";

/**
 * The document as a client renderer may read it: every string under `meta` and `auditContext`, at any depth and whatever
 * the field is called, that names a machine path is replaced whole. It is never cut: where a path ends inside prose is
 * not knowable (src/client-path-text.ts). `withheld` names each replaced field. With nothing to replace, `document` is
 * the input itself.
 */
export function withholdMetaMachinePaths<T>(input: T): { document: T; withheld: string[] } {
  const withheld: string[] = [];
  const clean = (value: unknown, at: string): unknown => {
    if (typeof value === "string") {
      if (!namesMachinePath(value)) return value;
      withheld.push(at);
      return WITHHELD_META_TEXT;
    }
    if (value === null || typeof value !== "object") return value;
    const entries = Object.entries(value).map(([key, entry]) => [key, entry, clean(entry, `${at}.${key}`)] as const);
    if (entries.every(([, before, after]) => before === after)) return value;
    return Array.isArray(value) ? entries.map(([, , after]) => after) : Object.fromEntries(entries.map(([key, , after]) => [key, after]));
  };
  const source = input as { meta?: unknown; auditContext?: unknown };
  const meta = clean(source.meta, "meta");
  const auditContext = clean(source.auditContext, "auditContext");
  if (!withheld.length) return { document: input, withheld };
  return { document: { ...source, ...(source.meta === undefined ? {} : { meta }), ...(source.auditContext === undefined ? {} : { auditContext }) } as T, withheld };
}
