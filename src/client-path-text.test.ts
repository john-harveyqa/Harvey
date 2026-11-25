// GitLab !335 (335-S1-1, 335-R2-1, 335-R2-2, 335-R3-1, 335-R3-2, 335-S3-1, 335-S3-2, 335-S3-3) and GitLab #2223: error
// text a client reads must name files the way the client knows them and never by the operator's disk. Three rounds
// rewrote a finished message and each fixed one family of paths by breaking another, so every family is a row here:
// a fifth attempt that loses one of them fails this file.
import { mkdirSync, mkdtempSync, openSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { errorCause, foreignText, renderClientText, reportFrame, type ClientText } from "./client-path-text.js";
import { RefusedTargetFileError } from "./fs-walk.js";

const OUTSIDE = "<outside the scanned target>";
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function label(path: string, scope: string, boundary = scope): string {
  return renderClientText([{ absolutePath: path }], reportFrame(scope, boundary));
}

describe("a path is written for the directory the report is about", () => {
  it.each([
    // [why this row exists, scope, boundary, path, what the client reads]
    ["a file inside the target", "/srv/acme", "/srv/acme", "/srv/acme/package.json", "package.json"],
    ["a nested file inside the target", "/srv/acme", "/srv/acme", "/srv/acme/src/a.ts", "src/a.ts"],
    ["the target itself", "/srv/acme", "/srv/acme", "/srv/acme", "."],
    ["a trailing slash on the target", "/srv/acme/", "/srv/acme/", "/srv/acme/package.json", "package.json"],
    ["a doubled slash in the path", "/srv/acme", "/srv/acme", "/srv/acme//x.json", "x.json"],
    ["a `..` spelling of an inside path", "/srv/acme", "/srv/acme", "/srv/acme/../acme/x.json", "x.json"],
    // Round 3 split a path at each of these characters and printed the rest of the operator's path (335-R3-2, 335-S3-1).
    ["a space in an ancestor", "/Users/jane/Client Work/acme", "/Users/jane/Client Work/acme", "/Users/jane/Client Work/acme/package.json", "package.json"],
    ["a space in the account name", "/Users/John Smith/acme", "/Users/John Smith/acme", "/Users/John Smith/acme/package.json", "package.json"],
    ["a space in the first segment", "/My Projects/app", "/My Projects/app", "/My Projects/app/package.json", "package.json"],
    ["an apostrophe in an ancestor", "/Users/o'brien/acme", "/Users/o'brien/acme", "/Users/o'brien/acme/package.json", "package.json"],
    ["a comma in an ancestor", "/Users/Smith,John/acme", "/Users/Smith,John/acme", "/Users/Smith,John/acme/package.json", "package.json"],
    ["parentheses in an ancestor", "/Users/jane/proj(old)/acme", "/Users/jane/proj(old)/acme", "/Users/jane/proj(old)/acme/package.json", "package.json"],
    ["brackets, braces, = and : in an ancestor", "/Users/jane/[x]{y}=z:w/acme", "/Users/jane/[x]{y}=z:w/acme", "/Users/jane/[x]{y}=z:w/acme/package.json", "package.json"],
    ["non-ASCII ancestors", "/Users/zoë/Kunden – München/acme", "/Users/zoë/Kunden – München/acme", "/Users/zoë/Kunden – München/acme/tsconfig.json", "tsconfig.json"],
    ["iCloud Drive", "/Users/jane/Library/Mobile Documents/com~apple~CloudDocs/Clients/Acme/repo", "/Users/jane/Library/Mobile Documents/com~apple~CloudDocs/Clients/Acme/repo", "/Users/jane/Library/Mobile Documents/com~apple~CloudDocs/Clients/Acme/repo/tsconfig.json", "tsconfig.json"],
    ["a volume with a space above the account", "/Volumes/Work Drive/Users/jane/clients/acme", "/Volumes/Work Drive/Users/jane/clients/acme", "/Volumes/Work Drive/Users/jane/clients/acme/package.json", "package.json"],
    ["a space inside the target", "/srv/acme", "/srv/acme", "/srv/acme/My Docs/x.json", "My Docs/x.json"],
    // Round 2 replaced the root as a substring: `.-shared/...` for a sibling, and every slash for a root of `/` (335-R2-2).
    ["a sibling sharing the target's leading characters", "/x/app", "/x/app", "/x/app-shared/tsconfig.base.json", `${OUTSIDE}/tsconfig.base.json`],
    ["that sibling when the client's repository holds both", "/x/app", "/x", "/x/app-shared/tsconfig.base.json", "../app-shared/tsconfig.base.json"],
    ["a sibling whose name continues with a space", "/x/app", "/x", "/x/app copy/f.json", "../app copy/f.json"],
    ["a root of `/`", "/", "/", "/package.json", "package.json"],
    ["a root of `/`, nested", "/", "/", "/etc/x", "etc/x"],
    // The target is a workspace member: the anchor is the member, the client's tree reaches the repository root (335-R3-1).
    ["a file in the member", "/r/packages/web", "/r", "/r/packages/web/missing-base.json", "missing-base.json"],
    ["a file two folders above the member, in the repository", "/r/packages/api", "/r", "/r/tsconfig.base.json", "../../tsconfig.base.json"],
    ["another member of the same repository", "/r/packages/api", "/r", "/r/packages/shared/tsconfig.json", "../shared/tsconfig.json"],
    ["the repository root itself", "/r/packages/api", "/r", "/r", "../.."],
    ["a file above the repository", "/r/packages/api", "/r", "/tsconfig.base.json", `${OUTSIDE}/tsconfig.base.json`],
    // Above a plain target nothing is known to be the client's (GitLab #2223 allows a neutral placeholder).
    ["a file above a plain target", "/Users/jane/clients/acme", "/Users/jane/clients/acme", "/Users/jane/tsconfig.base.json", `${OUTSIDE}/tsconfig.base.json`],
    // A `../` chain out of the client's tree spelled the operator's folders (335-S3-3).
    ["the operator's home beside a shared target", "/Users/Shared/acme", "/Users/Shared/acme", "/Users/operator/.npmrc", `${OUTSIDE}/.npmrc`],
    ["another account's file", "/Users/operator/clients/acme", "/Users/operator/clients/acme", "/Users/someoneelse/.npmrc", `${OUTSIDE}/.npmrc`],
    ["a temp file elsewhere", "/private/tmp/scan/acme", "/private/tmp/scan/acme", "/private/var/folders/ab/xyz/T/f", `${OUTSIDE}/f`],
    ["a path sharing only `/`", "/srv/acme", "/srv/acme", "/opt/elsewhere/lib.d.ts", `${OUTSIDE}/lib.d.ts`],
    ["a directory that leads to the target", "/Users/jane/clients/acme", "/Users/jane/clients/acme", "/Users/jane", OUTSIDE],
    ["the directory just above the target", "/Users/jane/clients/acme", "/Users/jane/clients/acme", "/Users/jane/clients", OUTSIDE],
    ["the filesystem root", "/srv/acme", "/srv/acme", "/", OUTSIDE],
  ])("%s", (_why, scope, boundary, path, expected) => {
    expect(label(path, scope, boundary)).toBe(expected);
  });

  it("reads either spelling of the target: as given and as its real path (macOS /var, a symlinked root)", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-client-path-"));
    dirs.push(base);
    const real = realpathSync(base);
    const target = join(real, "Client Work", "acme");
    mkdirSync(target, { recursive: true });
    const link = join(real, "rootlink");
    symlinkSync(target, link);
    // The root as given, the message in the real spelling, and the reverse.
    expect(label(join(real, "Client Work", "acme", "x.json"), join(base, "Client Work", "acme"))).toBe("x.json");
    expect(label(join(target, "x.json"), link)).toBe("x.json");
    expect(label(join(link, "x.json"), link)).toBe("x.json");
    // A member linked in from outside the repository: its real spelling stands alone, and still reads as inside.
    const repo = join(real, "repo");
    mkdirSync(join(repo, "packages"), { recursive: true });
    symlinkSync(target, join(repo, "packages", "web"));
    expect(label(join(target, "x.json"), join(repo, "packages", "web"), repo)).toBe("x.json");
    expect(label(join(repo, "tsconfig.base.json"), join(repo, "packages", "web"), repo)).toBe("../../tsconfig.base.json");
    // An alias that is neither spelling is not recognised: it fails closed and names no directory.
    expect(label(join(link, "x.json"), target)).toBe(`${OUTSIDE}/x.json`);
  });
});

describe("a read failure is rebuilt from the error's fields, not its message", () => {
  it("prints the sentence Node prints, with the path as a value, under a root no tokenizer survives", () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-client-path-")));
    dirs.push(base);
    const target = join(base, "Client Work, (old) John's ö", "acme");
    mkdirSync(target, { recursive: true });
    let caught: unknown;
    try {
      openSync(join(target, "package.json"), "r");
    } catch (error) {
      caught = error;
    }
    const text = renderClientText(errorCause(caught), reportFrame(target));
    expect(text).toBe("ENOENT: no such file or directory, open 'package.json'");
    expect((caught as Error).message.split(`${target}/`).join("")).toBe(text);
  });

  it.each([
    ["a permission refusal", { code: "EACCES", errno: -13, syscall: "open", path: "/srv/acme/tsconfig.json" }, "EACCES: permission denied, open 'tsconfig.json'"],
    ["a two-path operation", { code: "ENOENT", errno: -2, syscall: "rename", path: "/srv/acme/a", dest: "/srv/elsewhere/b" }, `ENOENT: no such file or directory, rename 'a' -> '${OUTSIDE}/b'`],
    ["a failure with no path", { code: "EISDIR", errno: -21, syscall: "read" }, "EISDIR: illegal operation on a directory, read"],
    ["an error number the system does not know", { code: "EWEIRD", errno: -99999, syscall: "open", path: "/srv/acme/x" }, "EWEIRD: Unknown system error -99999, open 'x'"],
    ["no error number at all", { code: "EACCES", syscall: "open", path: "/srv/acme/x" }, "EACCES: system error, open 'x'"],
  ])("%s", (_why, fields, expected) => {
    // The message disagrees with the fields on purpose: it must not be read.
    const error = Object.assign(new Error("EACCES: permission denied, open '/Users/operator/secret/place.json'"), fields);
    expect(renderClientText(errorCause(error), reportFrame("/srv/acme"))).toBe(expected);
  });

  it("keeps a refusal's own words and withholds an unplanned exception that names a path", () => {
    const frame = reportFrame("/srv/acme");
    expect(renderClientText(errorCause(new RefusedTargetFileError("not read: it resolves outside the scanned target")), frame)).toBe("not read: it resolves outside the scanned target");
    expect(renderClientText(errorCause(new RangeError("Maximum call stack size exceeded")), frame)).toBe("Maximum call stack size exceeded");
    const missingModule = Object.assign(new Error("Cannot find module 'typescript'\nRequire stack:\n- /opt/harvey/src/source-inventory.ts"), { code: "MODULE_NOT_FOUND" });
    const withheld = renderClientText(errorCause(missingModule), frame);
    expect(withheld).toMatch(/^Error: detail withheld/);
    expect(withheld).not.toContain("/opt");
    expect(renderClientText(errorCause("open '/opt/harvey/x'"), frame)).toMatch(/^error: detail withheld/);
  });
});

describe("text from a program that knew paths is shown or withheld, never edited", () => {
  // Round 3 left each of these shapes absolute (335-S3-2); the first rounds' shapes are here too.
  it.each([
    ["quoted", "EACCES: permission denied, open '/srv/acme/x.json'"],
    ["at the start", "/srv/acme/x.json was not read"],
    ["after =", "path=/srv/acme/x.json"],
    ["after :", "open:/srv/acme/x.json"],
    ["in [ ]", "[/srv/acme/x.json]"],
    ["in { }", "{/srv/acme/x.json}"],
    ["after <", "</srv/acme/x.json>"],
    ["in parentheses", "failed (/srv/acme/a.ts)"],
    ["in backticks", "open `/srv/acme/x.json`"],
    ["a file URL", "Cannot find module 'file:///srv/acme/x.mjs'"],
    ["a doubled leading slash", "open '//srv/acme/x.json'"],
    ["after a tab", "open\t/srv/acme/x.json"],
    ["after a no-break space", "open\u00a0/srv/acme/x.json"],
    ["after a comma", "a,/srv/acme/x.json"],
    ["a drive path", "open C:\\Users\\jane\\x.json"],
    ["a UNC path", "open \\\\server\\share\\x.json"],
    ["a web address, which has the shape of a file URL", "see https://example.com/x/y"],
  ])("withholds %s", (_why, text) => {
    const shown = foreignText(text, "TS5012");
    expect(shown).toMatch(/^TS5012: detail withheld/);
    expect(shown).not.toContain("acme");
  });

  it.each([
    ["Cannot read file 'missing-base.json'."],
    ["File '../../tsconfig.base.json' not found."],
    ["Unexpected token / in JSON at position 3 (see a/b)"],
    ["on 11/24/2026 the ratio was 1/2, read and/or write, a / b"],
    ["Matched by include pattern 'src/**/*' in 'tsconfig.json'"],
    ["app/[id]/page.tsx and app/(group)/x.ts and @scope/pkg/index.ts and ~/x"],
    ["Compiler option 'outDir' requires a value of type string."],
    [""],
  ])("shows %j", (text) => {
    expect(foreignText(text, "TS1")).toBe(text);
  });
});

describe("the finished text is checked for the operator's own directories", () => {
  const scope = "/Users/jane/Client Work/acme/packages/web";
  const frame = reportFrame(scope, "/Users/jane/Client Work/acme");
  const said = (...parts: ClientText): string => renderClientText(parts, frame);

  it.each([
    ["the target's own path in any shape", "path=/Users/jane/Client Work/acme/packages/web/x.json"],
    ["the repository above the member", "see file:///Users/jane/Client Work/acme/tsconfig.base.json"],
    ["an ancestor of the repository", "prefix-/Users/jane/Client Work/other-client/x.json"],
    ["the account folder", "x/Users/jane/.npmrc"],
    ["another case of the same folder", "open '/users/JANE/client work/x'"],
    ["the home directory of the process", `open '${homedir()}/.npmrc'`],
  ])("withholds text holding %s", (_why, text) => {
    const result = said("TypeScript effective configuration is incomplete: ", text);
    expect(result).toMatch(/^detail withheld/);
    expect(result.toLowerCase()).not.toContain("jane");
  });

  it("leaves a parser's echo of the client's own file as it is", () => {
    // Round 3 rewrote these as if they were operator paths: `route <outside the scanned target>/users`.
    for (const text of [
      "Unexpected token '/', \"{\"a\": /api/users }\" is not valid JSON",
      "Nested mappings are not allowed in compact mappings at line 1, column 11:\n\npackages: /x: [\n          ^\n",
      "pattern /^foo$/ did not match; route /api/users is invalid; see https://example.com/x/y; /Users is a system folder",
    ]) expect(said(text)).toBe(text);
  });

  it("writes one cause differently for each report and keeps it one cause", () => {
    const cause: ClientText = ["Cannot read file '", { absolutePath: "/Users/jane/Client Work/acme/tsconfig.base.json" }, "'."];
    expect(renderClientText(cause, frame)).toBe("Cannot read file '../../tsconfig.base.json'.");
    expect(renderClientText(cause, reportFrame("/Users/jane/Client Work/acme"))).toBe("Cannot read file 'tsconfig.base.json'.");
    expect(renderClientText(cause, reportFrame(scope))).toBe(`Cannot read file '${OUTSIDE}/tsconfig.base.json'.`);
  });
});
