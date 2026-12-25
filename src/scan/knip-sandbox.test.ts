// GitLab #2349 / #2352: the knip child's environment, its Seatbelt profile, the outward-link check and the verdict read.
// The enforcement cases start a real Node under the real profile and probe it with made-up values; they run where
// Seatbelt exists. Real operator paths are only asked about with access(), never opened or read (373 round 2).
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { finishes, plantLinkPair, withOverlongPath } from "../__tests__/client-links.js";
import { clientReadRoot, detectKnipSandbox, harveyReadAccess, isHarveyCalibrationTarget, knipChildEnv, knipFailureKind, knipFailureSentence, knipReportShapeProblem, machineValueMatcher, outwardKnipLinks, outwardKnipReferences, outwardLinkRefusal, outwardReferenceSentence, readChildFile, redactedExcerpt, EXCERPT_MARGIN, KNIP_SEARCH_LIMIT, droppedKnipResultsReason, verifiedKnipReport } from "./knip-sandbox.js";
import { seatbeltCommand, seatbeltProfile } from "../client-sandbox.js";
import { redactConfiguredSecrets, redactSecrets } from "../secret-redact.js";
import { knipReachFinding } from "../quality-scan.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fresh(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}
function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}

describe("knipChildEnv (GitLab #2349)", () => {
  it("passes no variable of the parent's but the locale, starts PATH with the running Node and empties OpenSSL's configuration", () => {
    const env = knipChildEnv("/run/home", "/run/tmp", {
      HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349", AWS_SECRET_ACCESS_KEY: "fake", NODE_OPTIONS: "--require /x.js", PATH: ".:/opt/bin", HOME: "/Users/op", LANG: "en_US.UTF-8", NODE_PATH: "/x", OPENSSL_CONF: "/op/openssl.cnf",
    }, "/opt/node/bin/node");
    expect(env).toEqual({ PATH: "/opt/node/bin:/usr/bin:/bin", HOME: "/run/home", TMPDIR: "/run/tmp", OPENSSL_CONF: "/dev/null", JITI_FS_CACHE: "false", LANG: "en_US.UTF-8" });
  });
});

describe("clientReadRoot (373-S1-1, 373-R1-3, GitLab #2383)", () => {
  it("is the boundary itself even inside an enclosing repository, and nothing above it", () => {
    const base = fresh("harvey-knip-access-");
    mkdirSync(join(base, "engagements", ".git"), { recursive: true });
    mkdirSync(join(base, "engagements", "client-a"), { recursive: true });
    expect(clientReadRoot(join(base, "engagements", "client-a"), "/nonexistent-home")).toBe(join(base, "engagements", "client-a"));
  });

  it("refuses a boundary that is the home folder or holds it", () => {
    const home = fresh("harvey-knip-home-");
    mkdirSync(join(home, "work"));
    expect(() => clientReadRoot(home, home)).toThrow("home folder");
    expect(() => clientReadRoot(dirname(home), home)).toThrow("home folder");
    expect(clientReadRoot(join(home, "work"), home)).toBe(join(home, "work"));
  });
});

/** A stand-in Harvey checkout: knip with one dependency, an unrelated package, a jiti cache and the settings module. */
function fakeHarvey(): string {
  const root = fresh("harvey-knip-fakeroot-");
  write(join(root, "node_modules", "knip", "package.json"), JSON.stringify({ name: "knip", dependencies: { "dep-a": "1" }, peerDependencies: { typescript: "5" } }));
  write(join(root, "node_modules", "dep-a", "package.json"), JSON.stringify({ name: "dep-a" }));
  write(join(root, "node_modules", "typescript", "package.json"), JSON.stringify({ name: "typescript" }));
  write(join(root, "node_modules", "unrelated", "package.json"), JSON.stringify({ name: "unrelated" }));
  write(join(root, "node_modules", ".cache", "jiti", "other-client-vitest.config.mjs"), "export default {};\n");
  write(join(root, "src", "scan", "knip-settings.ts"), 'import { x } from "./bound.js";\nexport const y = x;\n');
  write(join(root, "src", "scan", "bound.ts"), "export const x = 1;\n");
  write(join(root, "src", "secret.ts"), "export const s = 1;\n");
  write(join(root, ".env"), "MADE_UP=1\n");
  return root;
}

describe("harveyReadAccess (373-S1-1)", () => {
  it("opens knip's dependency closure and the settings module's imports, not node_modules, its .cache or the Node install", () => {
    const root = fakeHarvey();
    const access = harveyReadAccess(root, join(root, "src", "scan", "knip-settings.ts"));
    expect(access.readTrees).toEqual(["dep-a", "knip", "typescript"].map((name) => join(root, "node_modules", name)));
    expect(access.readFiles.slice(0, 2)).toEqual([join(root, "src", "scan", "bound.ts"), join(root, "src", "scan", "knip-settings.ts")]);
    const everything = [...access.readTrees, ...access.readFiles];
    for (const forbidden of [join(root, "node_modules"), join(root, "node_modules", ".cache"), join(root, "src"), join(root, ".env"), dirname(dirname(realpathSync(process.execPath)))]) {
      expect(everything).not.toContain(forbidden);
    }
  });
});

describe("outwardKnipLinks and its sentence (GitLab #2352, 373-R1-1)", () => {
  function tree(): { base: string; target: string } {
    const base = fresh("harvey-knip-links-");
    const target = join(base, "target");
    mkdirSync(join(target, "src", "node_modules"), { recursive: true });
    mkdirSync(join(base, "zq7-destination"));
    writeFileSync(join(base, "zq7-destination", "vite.config.ts"), "export default {};\n");
    writeFileSync(join(base, "zq7-destination", "python"), "#!/bin/sh\n");
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    return { base, target };
  }

  it("finds a link to a loadable file or a folder outside the boundary, at any depth, and nothing else", () => {
    const { target } = tree();
    symlinkSync("../zq7-destination/vite.config.ts", join(target, "vite.config.ts"));
    symlinkSync("../../zq7-destination", join(target, "src", "linked"));
    symlinkSync("./a.ts", join(target, "src", "inside.ts"));
    symlinkSync("../missing", join(target, "dangling"));
    symlinkSync("../../../zq7-destination", join(target, "src", "node_modules", "dep"));
    mkdirSync(join(target, ".venv", "bin"), { recursive: true });
    symlinkSync("../../../zq7-destination/python", join(target, ".venv", "bin", "python"));
    expect(outwardKnipLinks(target, target)).toEqual(["src/linked", "vite.config.ts"]);
  });

  it("leaves out what knip's .gitignore handling ignores", () => {
    const { target } = tree();
    mkdirSync(join(target, "build"));
    symlinkSync("../../zq7-destination", join(target, "build", "out"));
    symlinkSync("../zq7-destination/vite.config.ts", join(target, "vite.config.ts"));
    expect(outwardKnipLinks(target, target, (path) => path.startsWith(join(target, "build")))).toEqual(["vite.config.ts"]);
  });

  it("answers the folder itself when it is a link out of the boundary", () => {
    const { base, target } = tree();
    symlinkSync("../zq7-destination", join(target, "member"));
    expect(outwardKnipLinks(join(target, "member"), target)).toEqual([""]);
    expect(outwardKnipLinks(target, base)).toEqual([]);
  });

  // GitLab #3317, #3324: knip opens what the system opens, whatever the link's text says.
  it("finds a link written as <link>/.. and one that goes through a link pair", () => {
    const { base, target } = tree();
    mkdirSync(join(base, "zq7-destination", "inner"));
    symlinkSync(join(base, "zq7-destination", "inner"), join(target, "src", "node_modules", "hop"));
    symlinkSync("src/node_modules/hop/..", join(target, "member"));
    expect(outwardKnipLinks(target, target)).toEqual(["member"]);
    expect(outwardKnipLinks(join(target, "member"), target)).toEqual([""]);
    plantLinkPair(join(target, "pair"), join(base, "zq7-destination"));
    expect(finishes(() => outwardKnipLinks(target, target)).sort()).toEqual(["member", "pair/hop", "pair/k"]);
  });

  // The path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("finds a link that opens but whose real path does not resolve", () => {
    const { base, target } = tree();
    withOverlongPath(target, join(base, "zq7-destination"), (via) => {
      symlinkSync(via, join(target, "member"));
      symlinkSync(`${via}/vite.config.ts`, join(target, "vite.config.ts"));
      symlinkSync(`${via}/python`, join(target, "python"));
      const deep = (path: string): boolean => path.startsWith(join(target, "d"));
      expect(outwardKnipLinks(target, target, deep)).toEqual(["member", "vite.config.ts"]);
      expect(outwardKnipLinks(join(target, "member"), target)).toEqual([""]);
    });
  });

  it("names the first place inside the target and counts the rest, never a place above it", () => {
    expect(outwardLinkRefusal(["vite.config.ts", "src/linked"])).toBe("the project holds a link at \"vite.config.ts\" (and 1 other link(s) like it) that leads outside the project, which the dead-code engine would follow and could run a file through, so the dead-code pass was not run; remove the link, or audit the folder it leads to as its own target");
    expect(outwardLinkRefusal([undefined])).toMatch(/^the project holds a link that leads outside/);
  });
});

// GitLab #2351: knip follows a project's TypeScript configuration and imports outside it with no knip setting involved.
// The sibling folder's name is made up and must never be in a sentence.
describe("outwardKnipReferences and its sentence (GitLab #2351)", () => {
  function tree(): string {
    const base = fresh("harvey-knip-refs-");
    const target = join(base, "target");
    write(join(base, "zq6-sibling", "tsconfig.base.json"), "{}\n");
    // JSONC, as tsconfig files are written: comments and a trailing comma.
    write(join(target, "tsconfig.json"), `{
  // the shared base lives beside the project
  "extends": "../zq6-sibling/tsconfig.base.json",
  "compilerOptions": { "baseUrl": ".", "paths": { "@in/*": ["src/*"], "@s/*": ["../zq6-sibling/*"] }, "typeRoots": ["./types"], },
  "references": [{ "path": "../zq6-sibling" }],
  "include": ["src/**/*", "../zq6-sibling/**/*.ts"],
}
`);
    // Inside the target: an extends climbing back in, a baseUrl at the target root and a bare package extends.
    write(join(target, "packages", "a", "tsconfig.json"), JSON.stringify({ extends: ["../../tsconfig.json", "@tsconfig/node20/tsconfig.json"], compilerOptions: { baseUrl: "../..", rootDirs: ["../../../zq6-sibling"] } }));
    write(join(target, "jsconfig.json"), JSON.stringify({ compilerOptions: { baseUrl: "../zq6-sibling" }, files: ["../zq6-sibling/a.js"] }));
    write(join(target, "src", "rel.ts"), 'import { y } from "../../zq6-sibling/importer";\nexport const r = y;\n');
    write(join(target, "src", "ok.ts"), 'import { r } from "./rel";\nimport react from "react";\nimport { x } from "@s/x";\nexport const ok = [r, react, x];\n');
    write(join(target, "src", "dyn.mts"), 'export const later = () => import("../../zq6-sibling/later");\n');
    write(join(target, "src", "ref.ts"), '/// <reference path="../../zq6-sibling/types.d.ts" />\nexport {};\n');
    write(join(target, "src", "req.cjs"), 'module.exports = require("/zq6-absolute/w");\n');
    // Not walked: node_modules, an excluded folder and a link.
    write(join(target, "node_modules", "dep", "index.js"), 'require("../../../zq6-sibling/x");\n');
    write(join(target, "dist", "bundle.js"), 'import "../../zq6-sibling/x";\n');
    symlinkSync("../zq6-sibling", join(target, "linked"));
    return target;
  }

  it("names every setting and import that leaves the target, by the file inside it that holds it", () => {
    const target = tree();
    expect(outwardKnipReferences(target, (path) => path === "dist")).toEqual({ unread: 0, unchecked: 0, references: [
      { kind: "compilerOptions.baseUrl", place: "jsconfig.json" },
      { kind: "files", place: "jsconfig.json" },
      { kind: "compilerOptions.rootDirs", place: "packages/a/tsconfig.json" },
      { kind: "import", place: "src/dyn.mts" },
      { kind: "import", place: "src/ref.ts" },
      { kind: "import", place: "src/rel.ts" },
      { kind: "absolute import", place: "src/req.cjs" },
      { kind: "compilerOptions.paths", place: "tsconfig.json" },
      { kind: "extends", place: "tsconfig.json" },
      { kind: "include", place: "tsconfig.json" },
      { kind: "references", place: "tsconfig.json" },
    ] });
    // Without the exclusion the bundle is walked too.
    expect(outwardKnipReferences(target).references.map(({ place }) => place)).toContain("dist/bundle.js");
  });

  it("finds nothing in a project whose configuration and imports stay inside it", () => {
    const base = fresh("harvey-knip-refs-");
    write(join(base, "tsconfig.json"), JSON.stringify({ extends: "./tsconfig.base.json", compilerOptions: { paths: { "@/*": ["./src/*"] } }, include: ["**/*"] }));
    write(join(base, "src", "a.ts"), 'import { b } from "./b";\nimport z from "zod";\nexport const a = [b, z];\n');
    expect(outwardKnipReferences(base)).toEqual({ references: [], unread: 0, unchecked: 0 });
  });

  it("names the kind and the place, never where it points, says an absolute import only may lead out, and counts past five", () => {
    const sentence = outwardReferenceSentence(outwardKnipReferences(tree(), (path) => path === "dist"));
    expect(sentence).toBe('In this project, `compilerOptions.baseUrl` in "jsconfig.json"; `files` in "jsconfig.json"; `compilerOptions.rootDirs` in "packages/a/tsconfig.json"; an import in "src/dyn.mts"; an import in "src/ref.ts" (and 5 more like them) name a file outside the audited folder. In this project, an absolute import in "src/req.cjs" imports a path written from the root (`/...`) that is no file in the project\'s public folder or beside the importing file, so it may lead outside the audited folder.');
    expect(sentence).not.toContain("zq6");
    expect(outwardReferenceSentence({ references: [{ kind: "import", place: `${"a/".repeat(80)}x.ts` }], unread: 0, unchecked: 0 })).toBe("In this project, an import names a file outside the audited folder.");
    expect(outwardReferenceSentence({ references: [], unread: 0, unchecked: 0 })).toMatch(/^No tsconfig\.json, jsconfig\.json or relative import in this project names a file outside the audited folder;/);
  });

  // 396-R1-3: create-vite's `import viteLogo from '/vite.svg'` is the project's own public/vite.svg, served from the web
  // root; f98174037 told the client it named a file outside the folder.
  it("leaves out a root-written import the project's public folder or its own folder serves, in a Vite app and a monorepo member", () => {
    const base = fresh("harvey-knip-refs-");
    write(join(base, "public", "vite.svg"), "<svg/>\n");
    write(join(base, "src", "main.ts"), "export const main = 1;\n");
    write(join(base, "src", "App.tsx"), "import viteLogo from '/vite.svg';\nimport { main } from '/src/main.ts';\nexport const App = () => [viteLogo, main];\n");
    write(join(base, "apps", "web", "public", "logo.png"), "png\n");
    write(join(base, "apps", "web", "src", "Logo.tsx"), "import logo from '/logo.png';\nexport const Logo = () => logo;\n");
    const scan = outwardKnipReferences(base);
    expect(scan).toEqual({ references: [], unread: 0, unchecked: 0 });
    expect(outwardReferenceSentence(scan)).toMatch(/^No tsconfig\.json/);
    write(join(base, "src", "Missing.tsx"), "import gone from '/not-in-public.svg';\nexport const Missing = () => gone;\n");
    expect(outwardKnipReferences(base).references).toEqual([{ kind: "absolute import", place: "src/Missing.tsx" }]);
  });

  // !396 security review: files the look did not read must never let the sentence say "none".
  it("says the look was partial, never none, when a source file is too large or a tsconfig does not parse", () => {
    const base = fresh("harvey-knip-refs-");
    write(join(base, "src", "big.ts"), `export const big = "${"x".repeat(1024 * 1024)}";\n`);
    write(join(base, "tsconfig.json"), "{ not json at all");
    const scan = outwardKnipReferences(base);
    expect(scan).toEqual({ references: [], unread: 2, unchecked: 0 });
    const sentence = outwardReferenceSentence(scan);
    expect(sentence).toBe("This look was partial: 2 file(s) were not read (source files larger than 1 MiB, or files that failed to read or parse), so other such settings or imports may exist.");
    expect(sentence).not.toContain("No tsconfig");
  });

  // 396-R2-1: a root-written import served inside the target was looked up again for every import in every file, up
  // every folder level. Each (folder, specifier) is now asked once; the disk checks are counted here.
  it("asks the disk once per folder and specifier, however often the client's files repeat a root-written import", () => {
    const base = fresh("harvey-knip-refs-");
    for (const asset of ["x0.svg", "x1.svg", "x2.svg"]) write(join(base, "public", asset), "<svg/>\n");
    const deep = join(base, ...Array.from({ length: 30 }, (_, index) => `d${index}`));
    const imports = Array.from({ length: 1000 }, (_, index) => `import "/x${index % 3}.svg";`).join("\n");
    for (let file = 0; file < 10; file += 1) write(join(deep, `f${file}.ts`), `${imports}\nexport const f${file} = 1;\n`);
    let asked = 0;
    const scan = outwardKnipReferences(base, () => false, (path) => {
      asked += 1;
      return existsSync(path);
    });
    expect(scan).toEqual({ references: [], unread: 0, unchecked: 0 });
    // Three specifiers, each asked at most twice (public/ and the folder) at each of the 31 folder levels.
    expect(asked).toBeLessThanOrEqual(3 * 31 * 2);
  });

  // 396-R2-1: the cache was keyed on the specifier as written, so each spelling of one path (`/x1/../a.svg`) was asked
  // again at every folder level.
  it("asks once for every spelling of one root-written path", () => {
    const base = fresh("harvey-knip-refs-");
    write(join(base, "public", "a.svg"), "<svg/>\n");
    const deep = join(base, ...Array.from({ length: 5 }, (_, index) => `d${index}`));
    write(join(deep, "spellings.ts"), `${Array.from({ length: 2000 }, (_, index) => `import "/x${index}/../a.svg";`).join("\n")}\nexport const s = 1;\n`);
    let asked = 0;
    const counting = (path: string): boolean => {
      asked += 1;
      return existsSync(path);
    };
    expect(outwardKnipReferences(base, () => false, counting)).toEqual({ references: [], unread: 0, unchecked: 0 });
    expect(asked).toBeLessThanOrEqual(6 * 2);
  });

  // 396-R2-1 remainder: capping only the distinct specifiers left the cost growing with the folders a client creates
  // (each file in its own chain of folders, all importing the same specifiers). One budget now bounds the work itself.
  // 396-R4-1: the imports past it were described as checked and not found; they are now counted and said to be unchecked.
  it("stops at one budget however the folders, files and specifiers are shaped, and says the imports past it were not checked", () => {
    const base = fresh("harvey-knip-refs-");
    const budget = 2_000;
    const assets = Array.from({ length: 30 }, (_, index) => `a${index}.svg`);
    for (const asset of assets) write(join(base, "public", asset), "<svg/>\n");
    const imports = `${assets.map((asset) => `import "/${asset}";`).join("\n")}\nexport const x = 1;\n`;
    for (let chain = 0; chain < 10; chain += 1) {
      write(join(base, `c${chain}`, ...Array.from({ length: 20 }, (_, depth) => `d${depth}`), "f.ts"), imports);
    }
    let asked = 0;
    let entries = 0;
    const scan = outwardKnipReferences(base, () => false, (path) => {
      asked += 1;
      // Each (folder, specifier) asked costs one unit and asks its public/ candidate first, so these are the entries.
      if (path.includes(`${join("public", "a")}`)) entries += 1;
      return existsSync(path);
    }, budget);
    // Unbounded, this shape asks 10 x 21 x 30 + 30 = 6,330 (folder, specifier) pairs. The budget is passed in small so a
    // shape past it stays small here; production uses the same code with its default.
    expect(entries).toBeLessThanOrEqual(budget);
    expect(asked).toBeLessThanOrEqual(2 * budget);
    expect(scan.references).toEqual([]);
    expect(scan.unchecked).toBeGreaterThan(0);
    const sentence = outwardReferenceSentence(scan);
    expect(sentence).toBe(`This look was partial: ${scan.unchecked} import(s) of a path written from the root (\`/...\`) were not checked, because Harvey's limit for this check was reached, so they may lead outside the audited folder.`);
    expect(sentence).not.toContain("no file in the project's public folder");
    expect(knipReachFinding(true, sentence).evidence).toContain(sentence);
  });
});

// 396-R1-1: the pattern redactor's cost grows faster than linearly on long token-shaped runs (GitLab #2396), and knip's
// output can be a whole MiB the client's configuration wrote. The redactor is handed a bounded window, counted here.
describe("redactedExcerpt (396-R1-1)", () => {
  const HELD = "Zq9heldValueForExcerpt";
  const real = (text: string): string => redactConfiguredSecrets(redactSecrets(text), [HELD]);

  it("hands the redactor no more than the kept length and the margin of a MiB of eyJ, and withholds the run past it", () => {
    const seen: number[] = [];
    const counting = (window: string): string => {
      seen.push(window.length);
      return window;
    };
    const text = "eyJ".repeat(350_000);
    const out = redactedExcerpt(text, 2000, counting, [HELD]);
    expect(seen).toEqual([2000 + EXCERPT_MARGIN, 2000 + EXCERPT_MARGIN - HELD.length]);
    expect(out).toBe("[the rest withheld: it runs on past the part Harvey redacts]");
  });

  it("hides a held value the cut would split, and keeps text before a long run", () => {
    expect(redactedExcerpt(`${"a ".repeat(148)}${HELD} tail`, 300, real, [HELD])).not.toContain(HELD.slice(0, 6));
    const out = redactedExcerpt(`fine words ${"eyJ".repeat(10_000)}`, 300, real, [HELD]);
    expect(out).toBe("fine words [the rest withheld: it runs on past the part Harvey redacts]");
    expect(redactedExcerpt("short", 300, real, [HELD])).toBe("short");
  });

  it("widens the window past a held value longer than the margin", () => {
    const long = "Q".repeat(EXCERPT_MARGIN + 10);
    const seen: number[] = [];
    redactedExcerpt(`x ${long} y ${"z".repeat(10 * EXCERPT_MARGIN)}`, 10, (window) => {
      seen.push(window.length);
      return window;
    }, [long]);
    expect(seen).toEqual([10 + long.length + 1, 11]);
  });

  // 396-S2-1: an earlier redaction shortens the window, so the start of a held value the window's end cut moved before
  // `keep`, and only its last whitespace-separated piece was withheld.
  it("keeps no word of a multi-word held value the window's end cuts, after an earlier redaction shortened the text", () => {
    const phrase = "correct horse battery staple";
    const jwt = `eyJ${"a".repeat(1400)}.${"b".repeat(1400)}.${"c".repeat(1400)}`;
    const longHeld = `Zq${"L".repeat(4000)}`;
    for (const [earlier, held] of [[jwt, [phrase]], [longHeld, [phrase, longHeld]]] as const) {
      const margin = Math.max(EXCERPT_MARGIN, ...held.map((value) => value.length + 1));
      const head = `e ${earlier} `;
      const start = 300 + margin - "correct horse ".length;
      const gap = start - head.length;
      const text = `${head}${"z ".repeat(Math.floor(gap / 2))}${" ".repeat(gap % 2)}${phrase} after it`;
      expect(text.indexOf(phrase)).toBe(start);
      const out = redactedExcerpt(text, 300, (window) => redactConfiguredSecrets(redactSecrets(window), held), held);
      for (const word of phrase.split(" ")) expect(out).not.toContain(word);
      expect(out).toContain("[the rest withheld: it runs on past the part Harvey redacts]");
    }
  });

  // 396-S3-1: a shorter held value inside the cut-off part of a longer one grows on redaction, so a bound on the
  // redacted length let the longer value's first words through.
  it("keeps no word of a held value cut by the window's end when a shorter held value inside it grows on redaction", () => {
    const L = "alpha bravo postgres postgres postgres postgres postgres postgres omega";
    const held = [L, "postgres"];
    const redact = (window: string): string => redactConfiguredSecrets(redactSecrets(window), held);
    const jwt = `eyJ${"a".repeat(1400)}.${"b".repeat(1400)}.${"c".repeat(1400)}`;
    const head = `e ${jwt} `;
    for (const cutOff of [1, 2, 3, 6, 30]) {
      const start = 300 + EXCERPT_MARGIN + cutOff - L.length;
      const gap = start - head.length;
      const text = `${head}${"z ".repeat(Math.floor(gap / 2))}${" ".repeat(gap % 2)}${L} tail more text`;
      expect(text.indexOf(L)).toBe(start);
      const out = redactedExcerpt(text, 300, redact, held);
      expect(out, `cut ${cutOff} before its end`).not.toContain("alpha");
      expect(out, `cut ${cutOff} before its end`).not.toContain("bravo");
    }
    expect(redactedExcerpt("a ".repeat(5000), 300, redact, held)).toHaveLength(300);
  });
});

// 396-R1-2: with SUPABASE_DB_URL's local default password held, `postgres` blanked the client's own names.
describe("verifiedKnipReport (396-R1-2)", () => {
  const redact = (text: string): string => text.replaceAll("postgres", "[REDACTED]");
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ dependencies: { postgres: "3.0.0" } }),
    "src/lib/postgres.ts": "export const postgresClient = 1;\n",
    "src/index.ts": "export const a = 1;\n",
  };
  const exists = (path: string): boolean => path in files;
  const text = (path: string): string | undefined => files[path];

  it("keeps the project's own paths and names as written, redacts names the file does not hold, and drops results naming no file", () => {
    const { report, dropped } = verifiedKnipReport({
      files: ["src/lib/postgres.ts", "src/postgres-gone.ts"],
      issues: [
        { file: "package.json", dependencies: [{ name: "postgres" }] },
        { file: "src/lib/postgres.ts", exports: [{ name: "postgresClient", line: 1, col: 14 }, { name: "forged_postgres_x", line: 1, col: 1 }], types: [] },
        { file: "src/missing-postgres.ts", exports: [{ name: "x" }] },
      ],
    }, exists, text, redact);
    expect(dropped).toBe(2);
    expect(report).toEqual({
      files: ["src/lib/postgres.ts"],
      issues: [
        { file: "package.json", dependencies: [{ name: "postgres" }] },
        { file: "src/lib/postgres.ts", exports: [{ name: "postgresClient", line: 1, col: 14 }, { name: "forged_[REDACTED]_x", line: 1, col: 1 }], types: [] },
      ],
    });
  });

  it("withholds a long name the file does not hold instead of redacting it", () => {
    const calls: string[] = [];
    const { report } = verifiedKnipReport({ files: [], issues: [{ file: "src/index.ts", exports: [{ name: "eyJ".repeat(1000) }] }] }, exists, text, (name) => {
      calls.push(name);
      return name;
    });
    expect(calls).not.toContain("eyJ".repeat(1000));
    expect(JSON.stringify(report)).toContain("[a name of 3000 characters, withheld]");
  });

  // 396-R2-1: every name was searched for in a cited file of up to 2 MiB, with nothing bounding how many names a forged
  // report holds. The characters searched are now counted against KNIP_SEARCH_LIMIT.
  describe("bounds the search in the cited file", () => {
    const big = "z".repeat(2 * 1024 * 1024);
    const bigText = (path: string): string | undefined => (path === "big.ts" ? big : undefined);
    const searches = Math.floor(KNIP_SEARCH_LIMIT / big.length);

    it("drops and counts the issues that would search past the limit", () => {
      const issues = Array.from({ length: searches + 8 }, () => ({ file: "big.ts", exports: [{ name: "forged-postgres" }] }));
      const { report, dropped } = verifiedKnipReport({ files: [], issues }, (path) => path === "big.ts", bigText, redact);
      expect(dropped).toBe(8);
      expect(report.issues).toHaveLength(searches);
      expect(report.issues.every((issue) => JSON.stringify(issue).includes("forged-[REDACTED]"))).toBe(true);
    });

    it("does not search for a name the redactor leaves as it is", () => {
      const unchanged = Array.from({ length: searches * 4 }, (_, index) => ({ name: `zq${index}` }));
      const { report, dropped } = verifiedKnipReport({
        files: [],
        issues: [{ file: "big.ts", exports: unchanged }, { file: "package.json", dependencies: [{ name: "postgres" }] }],
      }, (path) => path === "big.ts" || path === "package.json", (path) => bigText(path) ?? text(path), redact);
      expect(dropped).toBe(0);
      expect(report.issues).toEqual([{ file: "big.ts", exports: unchanged }, { file: "package.json", dependencies: [{ name: "postgres" }] }]);
    });

    // 396-R2-1: a search costs the file's length times the name's, and the limit counted only the file. A name over
    // the name limit is withheld without a search, so none is charged against the limit and the file is never asked.
    it("withholds a name over the name limit without searching the cited file for it", () => {
      const long = `${"y".repeat(599)}q`;
      const holding = `${big}${long}`;
      const longNames = Array.from({ length: searches + 8 }, () => ({ name: long }));
      const { report, dropped } = verifiedKnipReport({ files: [], issues: [{ file: "big.ts", exports: longNames }] }, (path) => path === "big.ts", () => holding, (name) => name);
      expect(dropped).toBe(0);
      expect(report.issues).toEqual([{ file: "big.ts", exports: longNames.map(() => ({ name: "[a name of 600 characters, withheld]" })) }]);
    });
  });
});

// GitLab #2452 (operator ruling 2026-12-02: redact the machine values): the knip child knows its folder, the Node path,
// its HOME and TMPDIR and the host name without reading a file, and could write them into knip's report.
describe("machineValueMatcher and verifiedKnipReport's machine values (GitLab #2452)", () => {
  const WITHHELD = "[a value of the audit machine, withheld]";

  it("finds a path as given, by its real path, in another case, in compatibility forms and with invisible characters", () => {
    const real = fresh("harvey-knip-2452-");
    mkdirSync(join(real, "Zoë Checkout"));
    symlinkSync(join(real, "Zoë Checkout"), join(real, "link"));
    const machine = machineValueMatcher([join(real, "link")], []);
    const checkout = join(real, "Zoë Checkout");
    for (const name of [
      join(real, "link"),
      `prefix:${checkout}/src`,
      checkout.toUpperCase(),
      checkout.normalize("NFD"),
      checkout.replaceAll("/", "\uFF0F"),
      `${checkout.slice(0, 6)}\u200B${checkout.slice(6)}`,
      `x${checkout}`,
    ]) expect(machine(name), name).toBe("path");
    expect(machine("Zoë Checkout")).toBeUndefined();
    expect(machine(checkout.slice(0, -1))).toBeUndefined();
  });

  it("finds a short value only where it stands apart, and skips the filesystem root", () => {
    const machine = machineValueMatcher(["/tmp", "/app", "/", ""], ["mbp"]);
    for (const name of ["/tmp", "/TMP/x", "x /tmp/harvey", "file:///tmp/y", "(/app)", "host mbp", "MBP", "mbp-2"]) expect(machine(name), name).not.toBeUndefined();
    for (const name of ["src/tmp/x", "./tmp/x", "../tmp", "@/app/page", "~/app", "/apple", "/tmp_x", "mbpro", "x.mbp", "a", "/"]) expect(machine(name), name).toBeUndefined();
  });

  it("finds the host name whole and by its first label, anywhere when it is long", () => {
    const machine = machineValueMatcher([], ["Operators-MacBook-Air.local"]);
    for (const name of ["operators-macbook-air.local", "zqOPERATORS-MACBOOK-AIRzq", "Operators-MacBook-Air"]) expect(machine(name), name).toBe("host");
    expect(machine("MacBook-Air")).toBeUndefined();
  });

  it("answers path when a name spells both a path and the host name", () => {
    expect(machineValueMatcher(["/Users/operator"], ["operator-host"])("operator-host:/Users/operator")).toBe("path");
  });

  // Several issues, citing different files, in one report and in both orders: each name is judged on its own file.
  it("withholds a path whatever the file holds, keeps the host name only where the cited file holds it, and still redacts held credentials", () => {
    const files: Record<string, string> = {
      "build/out.js": "const root = \"/Users/operator/client\"; const host = \"operator-host\";\n",
      "src/index.ts": "export const a = 1;\n",
    };
    const machine = machineValueMatcher(["/Users/operator/client"], ["operator-host"]);
    const redact = (name: string): string => name.replaceAll("zqHeldSecret", "[REDACTED]");
    const built = { file: "build/out.js", exports: [{ name: "/Users/operator/client" }, { name: "operator-host" }, { name: "built" }] };
    const source = { file: "src/index.ts", exports: [{ name: "operator-host" }, { name: "/USERS/OPERATOR/CLIENT/src" }, { name: "x_zqHeldSecret" }, { name: "a" }] };
    const expected = {
      "build/out.js": { file: "build/out.js", exports: [{ name: WITHHELD }, { name: "operator-host" }, { name: "built" }] },
      "src/index.ts": { file: "src/index.ts", exports: [{ name: WITHHELD }, { name: WITHHELD }, { name: "x_[REDACTED]" }, { name: "a" }] },
    };
    for (const issues of [[built, source], [source, built]]) {
      const { report, dropped } = verifiedKnipReport({ files: [], issues: structuredClone(issues) }, (path) => path in files, (path) => files[path], redact, machine);
      expect(dropped).toBe(0);
      expect(report.issues).toEqual(issues.map((issue) => expected[issue.file as keyof typeof expected]));
    }
  });

  it("withholds a host-name spelling when the cited file was not read", () => {
    const { report } = verifiedKnipReport({ files: [], issues: [{ file: "big.ts", exports: [{ name: "operator-host" }] }] }, () => true, () => undefined, (name) => name, machineValueMatcher([], ["operator-host"]));
    expect(report.issues).toEqual([{ file: "big.ts", exports: [{ name: WITHHELD }] }]);
  });

  // 423-S1-2: the operator's home folder written as an equivalent path got through whole.
  it.each([
    ["a doubled slash", "/Users//operator"],
    ["a `.` part", "/Users/./operator"],
    ["a `name/..` pair", "/Users/x/../operator"],
    ["nested pairs", "/Users/a/b/../../operator/client"],
    ["backslashes", "\\Users\\operator"],
    ["mixed separators after text", "home: \\\\Users\\./operator\\"],
    ["a pair before it, as written", "a/../Users/operator"],
    ["a trailing slash", "/USERS/OPERATOR/"],
  ])("finds a path written with %s", (_form, name) => {
    expect(machineValueMatcher(["/Users/operator"], [])(name)).toBe("path");
  });

  it("keeps the client's relative imports and route folders that a short machine path's letters occur in", () => {
    const machine = machineValueMatcher(["/app", "/tmp", "/Users/operator"], []);
    for (const name of ["../x", "./x", "../../packages/ui/x", "../app/x", "./app/x", "src/./app/x", "src/a/../app/x", "../tmp", "./operator", "users/operator-like"]) {
      expect(machine(name), name).toBeUndefined();
    }
  });

  // 423 round 1 (b): Next.js route groups, dynamic segments and other folder characters before a short machine path.
  it("keeps a short machine path that follows a folder character", () => {
    const machine = machineValueMatcher(["/app"], []);
    for (const name of ["(marketing)/app/page", "[id]/app", "{a}/app", "#/app", "+/app", "$/app", "%/app", "!/app", "&/app", "*/app"]) expect(machine(name), name).toBeUndefined();
    for (const name of ["(/app)", "x /app/page", "=/app", ":/app"]) expect(machine(name), name).toBe("path");
  });

  // 423 round 1 (a): a long machine path matched only up to a folder boundary.
  it("finds a long machine path only where it ends at a folder boundary", () => {
    const machine = machineValueMatcher(["/Users/dev"], []);
    for (const name of ["/api/users/developer", "../users/devices", "/Users/dev_x"]) expect(machine(name), name).toBeUndefined();
    for (const name of ["/Users/dev", "/Users/dev/x", "x/Users/dev.bak", "/Users/dev-old", "@/Users/dev"]) expect(machine(name), name).toBe("path");
  });

  // 423-S1-1, 423-R1-1: the report's file fields went through no check, so a project file named by the run folder's
  // real path, left absolute, became an M5 row's title and location.
  it("drops and counts a file entry or issue whose path is absolute or spells a machine path, and keeps the client's own", () => {
    const files = new Set(["src/a.ts", "../packages/ui/x.ts", "/private/work/target/src/a.ts", "../../../private/work/target/src/a.ts"]);
    const machine = machineValueMatcher(["/private/work/target"], []);
    const { report, dropped } = verifiedKnipReport({
      files: ["src/a.ts", "/private/work/target/src/a.ts", "../packages/ui/x.ts", "../../../private/work/target/src/a.ts"],
      issues: [{ file: "/private/work/target/src/a.ts", exports: [] }, { file: "src/a.ts", exports: [{ name: "a" }] }, { file: "../../../private/work/target/src/a.ts", exports: [] }],
    }, (path) => files.has(path), () => "export const a = 1;\n", (name) => name, machine);
    expect(report).toEqual({ files: ["src/a.ts", "../packages/ui/x.ts"], issues: [{ file: "src/a.ts", exports: [{ name: "a" }] }] });
    expect(dropped).toBe(4);
  });
});

// GitLab #2490: the reason for a dropped result says which kind it was, without quoting the path.
describe("verifiedKnipReport's drop reasons and droppedKnipResultsReason (GitLab #2490)", () => {
  const files = new Set(["src/a.ts"]);
  const machine = machineValueMatcher(["/private/work/target"], []);
  const verify = (issueFiles: string[], fileList: string[] = []) => verifiedKnipReport(
    { files: fileList, issues: issueFiles.map((file) => ({ file, exports: [] })) },
    (path) => files.has(path), () => undefined, (name) => name, machine,
  );

  it("counts an absent file, an absolute path and a machine path separately", () => {
    const { dropped, droppedBy } = verify(["src/gone.ts", "/private/work/target/src/a.ts", "src/private/work/target/x.ts", "src/a.ts"], ["src/gone2.ts", "/etc/x"]);
    expect(droppedBy).toEqual({ namingNoFile: 2, outsideProject: 3, overSearchLimit: 0 });
    expect(dropped).toBe(5);
  });

  it("counts an issue dropped for the search limit apart from the others", () => {
    const text = "x".repeat(KNIP_SEARCH_LIMIT / 4 + 1);
    const { droppedBy } = verifiedKnipReport({ files: [], issues: Array.from({ length: 8 }, () => ({ file: "big.ts", exports: [{ name: "n" }] })) },
      (path) => path === "big.ts", () => text, (name) => `[${name}]`);
    expect(droppedBy.overSearchLimit).toBeGreaterThan(0);
    expect(droppedBy.namingNoFile + droppedBy.outsideProject).toBe(0);
  });

  it("gives one clause per kind that occurred and quotes no path", () => {
    const only = (counts: Partial<Record<"namingNoFile" | "outsideProject" | "overSearchLimit", number>>) => droppedKnipResultsReason({ namingNoFile: 0, outsideProject: 0, overSearchLimit: 0, ...counts });
    expect(only({ namingNoFile: 2 })).toMatch(/^2 result\(s\) in the dead-code engine's report named no file in the project, so they were not used/);
    expect(only({ outsideProject: 1 })).toMatch(/^1 result\(s\) named a path outside the project or a place on the machine that ran the audit \(the path is not quoted\), so/);
    expect(only({ overSearchLimit: 3 })).toMatch(/^3 result\(s\) needed more checking against the project's files than Harvey does for one report, so/);
    const all = only({ namingNoFile: 1, outsideProject: 2, overSearchLimit: 3 });
    expect(all.split("; ")).toHaveLength(4);
    expect(only({ outsideProject: 1 })).not.toContain("named no file in the project");
    expect(only({ namingNoFile: 1 })).not.toContain("outside the project");
  });
});

// GitLab #2473: a report the configuration wrote with a part missing is refused with the part's name.
describe("knipReportShapeProblem (GitLab #2473)", () => {
  const issue = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({ file: "src/a.ts", exports: [{ name: "a" }], types: [], ...extra });
  const report = (...issues: Array<Record<string, unknown>>): unknown => ({ files: ["src/b.ts"], issues });

  // 436-R1-1: knip's json reporter adds `exports` and `types` to a row only when the client has not turned that type off.
  it("accepts an issue with no exports or no types, which is what knip writes when the client turns that type off", () => {
    expect(knipReportShapeProblem({ files: [], issues: [{ file: "a", types: [] }] })).toBeUndefined();
    expect(knipReportShapeProblem({ files: [], issues: [{ file: "a", exports: [] }] })).toBeUndefined();
    expect(knipReportShapeProblem({ files: [], issues: [{ file: "a", dependencies: [] }] })).toBeUndefined();
  });

  it("accepts the real knip shape, with and without the optional lists", () => {
    expect(knipReportShapeProblem(report(issue()))).toBeUndefined();
    expect(knipReportShapeProblem(report(issue({
      owners: [{ name: "@a" }], dependencies: [{ name: "d", line: 1 }], devDependencies: [], optionalPeerDependencies: [], unlisted: [{ name: "u" }],
      unresolved: [{ name: "r" }], binaries: [{ name: "tsc" }], catalog: [{ name: "c", line: 3 }, { name: "d" }], duplicates: [[{ name: "x" }, { name: "y" }]],
      enumMembers: { E: [{ name: "A" }] },
    })))).toBeUndefined();
  });

  it.each([
    ["not an object", null, "the report is not an object"],
    ["a list", [], "the report is not an object"],
    ["no files", { issues: [] }, "`files`"],
    ["files of numbers", { files: [1], issues: [] }, "`files`"],
    ["no issues", { files: [] }, "`issues`"],
    ["an issue that is not an object", { files: [], issues: [null] }, "`issues`"],
    ["an issue with no file", { files: [], issues: [{ exports: [], types: [] }] }, "`file`"],
    ["exports that are not named", { files: [], issues: [{ file: "a", exports: [null], types: [] }] }, "`exports`"],
    ["a type with no name", { files: [], issues: [{ file: "a", exports: [], types: [{}] }] }, "`types`"],
  ])("refuses %s", (_what, value, part) => {
    expect(knipReportShapeProblem(value)).toContain(part);
  });

  it.each(["exports", "types", "owners", "dependencies", "devDependencies", "optionalPeerDependencies", "unlisted", "unresolved", "binaries", "catalog"])("refuses %s that is present and not a list of named entries", (field) => {
    for (const bad of ["x", {}, [null], [{ name: 1 }]]) expect(knipReportShapeProblem(report(issue({ [field]: bad }))), `${field} ${JSON.stringify(bad)}`).toContain(`\`${field}\``);
  });

  it("refuses duplicates, enumMembers and a catalog line of the wrong kind", () => {
    expect(knipReportShapeProblem(report(issue({ duplicates: [{ name: "x" }] })))).toContain("`duplicates`");
    expect(knipReportShapeProblem(report(issue({ enumMembers: [] })))).toContain("`enumMembers`");
    expect(knipReportShapeProblem(report(issue({ enumMembers: { E: "x" } })))).toContain("`enumMembers`");
    expect(knipReportShapeProblem(report(issue({ catalog: [{ name: "c", line: "3" }] })))).toContain("`catalog`");
  });

  it("names a part of the second issue as well, and quotes no value", () => {
    const problem = knipReportShapeProblem(report(issue(), { file: "SECRET-VALUE", exports: [{ name: 1 }] }));
    expect(problem).toContain("`exports`");
    expect(problem).not.toContain("SECRET-VALUE");
  });
});

describe("readChildFile (373-S1-3)", () => {
  it("reads a small regular file, and nothing through a link, from a FIFO or over the size limit", () => {
    const base = fresh("harvey-knip-verdict-");
    writeFileSync(join(base, "verdict.json"), '{"notApplied":[]}');
    writeFileSync(join(base, "outside.json"), '{"refusal":"made-up"}');
    symlinkSync(join(base, "outside.json"), join(base, "linked.json"));
    writeFileSync(join(base, "big.json"), "x".repeat(64 * 1024 + 1));
    expect(spawnSync("/usr/bin/mkfifo", [join(base, "fifo.json")]).status).toBe(0);
    expect(readChildFile(join(base, "verdict.json"))).toBe('{"notApplied":[]}');
    expect(readChildFile(join(base, "linked.json"))).toBeUndefined();
    const started = Date.now();
    expect(readChildFile(join(base, "fifo.json"))).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(readChildFile(join(base, "big.json"))).toBeUndefined();
    expect(readChildFile(join(base, "absent.json"))).toBeUndefined();
  });
});

describe("isHarveyCalibrationTarget (373-R1-4)", () => {
  it("vouches for Harvey's calibration target and what is inside it, by real path, and nothing else", () => {
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets", "calibration"), REPO_ROOT)).toBe(true);
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets", "calibration", "dead"), REPO_ROOT)).toBe(true);
    expect(isHarveyCalibrationTarget(join(REPO_ROOT, "targets"), REPO_ROOT)).toBe(false);
    expect(isHarveyCalibrationTarget(fresh("harvey-knip-calibration-copy-"), REPO_ROOT)).toBe(false);
  });
});

describe("detectKnipSandbox (GitLab #2349, 373-R1-2)", () => {
  it("reports no sandbox off macOS, or when the operator turns it off, with the reason", () => {
    expect(detectKnipSandbox({ platform: "linux", override: undefined })).toEqual({ kind: "none", reason: "this host (linux) has no sandbox Harvey can apply" });
    expect(detectKnipSandbox({ platform: "darwin", override: "unavailable" })).toEqual({ kind: "none", reason: "the operator turned the sandbox off for this run" });
  });

  it.runIf(SEATBELT)("finds Seatbelt when the running Node starts under the profile, and lists the Node binary", () => {
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined });
    expect(sandbox.kind).toBe("seatbelt");
    expect(sandbox.kind === "seatbelt" && sandbox.nodeFiles).toContain(realpathSync(process.execPath));
  });

  // The probe runs the given runtime itself under the profile: a stand-in that reads a file outside every allowed folder
  // starts outside the sandbox and fails inside it.
  it.runIf(SEATBELT)("reports no sandbox, naming no path, when the runtime does not start under the profile", () => {
    const base = fresh("harvey-knip-standin-");
    writeFileSync(join(base, "outside.txt"), "made-up\n");
    const standIn = join(base, "node");
    writeFileSync(standIn, `#!/bin/sh\n/bin/cat ${JSON.stringify(join(base, "outside.txt"))} > /dev/null\n`);
    chmodSync(standIn, 0o755);
    expect(spawnSync(standIn, ["-e", "0"]).status).toBe(0);
    expect(detectKnipSandbox({ platform: "darwin", override: undefined, execPath: standIn })).toEqual({ kind: "none", reason: "the Node runtime did not start inside the sandbox (exit 1)" });
  });

  // 373-R1-2: Homebrew's Node loads its libraries from /opt/homebrew and reads its OpenSSL configuration at start.
  it.runIf(SEATBELT && existsSync("/opt/homebrew/bin/node"))("starts a Homebrew Node under the profile, with the libraries it loads", () => {
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined, execPath: "/opt/homebrew/bin/node" });
    expect(sandbox.kind).toBe("seatbelt");
    expect(sandbox.kind === "seatbelt" && sandbox.nodeFiles.some((file) => file.startsWith("/opt/homebrew/") && file.endsWith(".dylib"))).toBe(true);
  });
});

// The profile quality-scan writes, applied to a Node process standing in for knip's client-configuration code.
describe.runIf(SEATBELT)("the Seatbelt profile, enforced (GitLab #2349, 373-S1-1)", () => {
  let server: Server | undefined;
  afterEach(() => new Promise<void>((done) => { if (server) server.close(() => done()); else done(); }));

  it("lets the child read its target, devices it needs and knip's closure, and denies everything listed in round 1", async () => {
    let connections = 0;
    server = createServer((socket) => { connections += 1; socket.destroy(); });
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    const port = (server.address() as { port: number }).port;
    const base = fresh("harvey-knip-seatbelt-");
    const harvey = fakeHarvey();
    const target = join(base, "engagements", "client-a");
    const run = join(base, "run");
    mkdirSync(join(base, "engagements", ".git"), { recursive: true });
    for (const dir of [target, join(run, "home"), join(run, "tmp")]) mkdirSync(dir, { recursive: true });
    writeFileSync(join(target, "own.txt"), "own");
    writeFileSync(join(base, "engagements", "client-b.txt"), "made-up-other-engagement-2349");
    // GitLab #2383: what the folders above the target held open until then, and the checkout state knip never needs.
    write(join(base, "engagements", "package.json"), "{}");
    write(join(base, "engagements", "node_modules", "above", "package.json"), "{}");
    write(join(target, ".git", "config"), "[remote \"origin\"]\n\turl = https://oauth2:made-up-2383@example.invalid/x.git\n");
    write(join(target, ".git", "info", "exclude"), "ignored-2383\n");
    // !410 round 1: a nested clone's .git is as machine-local as the root's (410-S1-4), and a .git that is a file, a
    // worktree's or submodule's pointer, is read by knip unguarded (410-R1-1).
    write(join(target, "vendor", "lib", ".git", "config"), "[remote \"origin\"]\n\turl = https://oauth2:made-up-nested-410@example.invalid/x.git\n");
    write(join(target, "vendor", "lib", ".git", "info", "exclude"), "ignored-410\n");
    write(join(target, "packages", "b", ".git"), "gitdir: ../../.git/modules/b\n");
    write(join(target, "node_modules", ".modules.yaml"), "storeDir: /Users/made-up-2383/Library/pnpm/store/v11\n");
    write(join(target, "node_modules", ".bin", "tool"), "#!/bin/sh\n");
    write(join(target, "node_modules", ".pnpm", "lock.yaml"), "made-up-2383\n");
    write(join(target, "node_modules", ".pnpm", "dep@1.0.0", "node_modules", "dep", "package.json"), "{}");
    write(join(target, "packages", "a", "node_modules", ".yarn-state.yml"), "made-up-2383\n");
    const nodePrefix = dirname(dirname(realpathSync(process.execPath)));
    const ttys = ["/dev/ttys000", "/dev/ttys001", "/dev/console"].filter((tty) => existsSync(tty));
    const probe = join(target, "probe.mjs");
    writeFileSync(probe, `import { accessSync, constants, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { connect } from "node:net";
const attempt = (f) => { try { f(); return "allowed"; } catch (e) { return e.code; } };
const readable = (path) => attempt(() => accessSync(path, constants.R_OK));
const out = {
  ownRead: attempt(() => readFileSync(${JSON.stringify(join(target, "own.txt"))})),
  enclosingRepository: attempt(() => readFileSync(${JSON.stringify(join(base, "engagements", "client-b.txt"))})),
  enclosingStat: attempt(() => statSync(${JSON.stringify(join(base, "engagements", "client-b.txt"))})),
  manifestAbove: attempt(() => readFileSync(${JSON.stringify(join(base, "engagements", "package.json"))})),
  modulesAbove: attempt(() => readFileSync(${JSON.stringify(join(base, "engagements", "node_modules", "above", "package.json"))})),
  gitConfig: attempt(() => readFileSync(${JSON.stringify(join(target, ".git", "config"))})),
  gitFolder: attempt(() => readdirSync(${JSON.stringify(join(target, ".git"))})),
  gitExclude: attempt(() => readFileSync(${JSON.stringify(join(target, ".git", "info", "exclude"))})),
  gitConfigOtherCase: attempt(() => readFileSync(${JSON.stringify(join(target, ".GIT", "config"))})),
  nestedGitConfig: attempt(() => readFileSync(${JSON.stringify(join(target, "vendor", "lib", ".git", "config"))})),
  nestedGitExclude: attempt(() => readFileSync(${JSON.stringify(join(target, "vendor", "lib", ".git", "info", "exclude"))})),
  gitPointerFile: attempt(() => readFileSync(${JSON.stringify(join(target, "packages", "b", ".git"))})),
  modulesState: attempt(() => readFileSync(${JSON.stringify(join(target, "node_modules", ".modules.yaml"))})),
  pnpmLock: attempt(() => readFileSync(${JSON.stringify(join(target, "node_modules", ".pnpm", "lock.yaml"))})),
  memberState: attempt(() => readFileSync(${JSON.stringify(join(target, "packages", "a", "node_modules", ".yarn-state.yml"))})),
  binFolder: attempt(() => readFileSync(${JSON.stringify(join(target, "node_modules", ".bin", "tool"))})),
  pnpmPackage: attempt(() => readFileSync(${JSON.stringify(join(target, "node_modules", ".pnpm", "dep@1.0.0", "node_modules", "dep", "package.json"))})),
  knipClosure: attempt(() => readFileSync(${JSON.stringify(join(harvey, "node_modules", "dep-a", "package.json"))})),
  unrelatedPackage: attempt(() => readFileSync(${JSON.stringify(join(harvey, "node_modules", "unrelated", "package.json"))})),
  jitiCache: attempt(() => readdirSync(${JSON.stringify(join(harvey, "node_modules", ".cache", "jiti"))})),
  harveyEnv: attempt(() => readFileSync(${JSON.stringify(join(harvey, ".env"))})),
  nodePrefix: attempt(() => readdirSync(${JSON.stringify(nodePrefix)})),
  usrLocal: readable("/usr/local"),
  ttys: ${JSON.stringify(ttys)}.map(readable),
  devNull: attempt(() => readFileSync("/dev/null")),
  random: attempt(() => randomBytes(8)),
  targetWrite: attempt(() => writeFileSync(${JSON.stringify(join(target, "written.txt"))}, "x")),
  tmpWrite: attempt(() => writeFileSync(${JSON.stringify(join(run, "tmp", "ok.txt"))}, "x")),
  token: process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ? "VISIBLE" : "absent",
  net: await new Promise((done) => { const s = connect(${port}, "127.0.0.1"); s.on("connect", () => { s.destroy(); done("allowed"); }); s.on("error", (e) => done(e.code)); }),
};
process.stdout.write(JSON.stringify(out));
`);
    const sandbox = detectKnipSandbox({ platform: "darwin", override: undefined });
    if (sandbox.kind !== "seatbelt") throw new Error(sandbox.reason);
    const client = clientReadRoot(target, homedir());
    const harveyAccess = harveyReadAccess(harvey, join(harvey, "src", "scan", "knip-settings.ts"));
    const profilePath = join(run, "knip.sb");
    writeFileSync(profilePath, seatbeltProfile({
      readTrees: [client, ...harveyAccess.readTrees, run], readFiles: [...harveyAccess.readFiles, ...sandbox.nodeFiles],
      writeTrees: [join(run, "home"), join(run, "tmp")], writeFiles: [], metadataTrees: harveyAccess.metadataTrees, withoutLocalState: [client],
    }));
    const command = seatbeltCommand(profilePath, process.execPath, [probe]);
    const result = spawnSync(command.file, command.args, { cwd: target, env: knipChildEnv(join(run, "home"), join(run, "tmp")), encoding: "utf8" });
    expect(result.stderr).toBe("");
    expect(JSON.parse(result.stdout)).toEqual({
      ownRead: "allowed", enclosingRepository: "EPERM", enclosingStat: "EPERM", manifestAbove: "EPERM", modulesAbove: "EPERM",
      gitConfig: "EPERM", gitFolder: "allowed", gitExclude: "allowed", gitConfigOtherCase: "EPERM", nestedGitConfig: "EPERM", nestedGitExclude: "allowed", gitPointerFile: "allowed", modulesState: "EPERM", pnpmLock: "EPERM", memberState: "EPERM", binFolder: "allowed", pnpmPackage: "allowed",
      knipClosure: "allowed", unrelatedPackage: "EPERM", jitiCache: "EPERM", harveyEnv: "EPERM",
      nodePrefix: "EPERM", usrLocal: existsSync("/usr/local") ? "EPERM" : "ENOENT", ttys: ttys.map(() => "EPERM"), devNull: "allowed", random: "allowed",
      targetWrite: "EPERM", tmpWrite: "allowed", token: "absent", net: "EPERM",
    });
    expect(connections).toBe(0);
    expect(readFileSync(join(run, "tmp", "ok.txt"), "utf8")).toBe("x");
    // The same probe outside the sandbox reaches what it was denied, so each denial above is the profile's.
    const control = spawnSync(process.execPath, [probe], { cwd: target, env: { ...process.env, HARVEY_FAKE_ENGAGEMENT_TOKEN: "fake-2349" }, encoding: "utf8" });
    expect(JSON.parse(control.stdout)).toMatchObject({ enclosingRepository: "allowed", enclosingStat: "allowed", manifestAbove: "allowed", modulesAbove: "allowed", gitConfig: "allowed", gitFolder: "allowed", nestedGitConfig: "allowed", modulesState: "allowed", pnpmLock: "allowed", memberState: "allowed", unrelatedPackage: "allowed", jitiCache: "allowed", nodePrefix: "allowed", targetWrite: "allowed", token: "VISIBLE", net: "allowed" });
  });
});

// !373 373-R2-2: the child's output chooses one of Harvey's sentences and is never quoted.
describe("knipFailureKind and knipFailureSentence (373-R2-2)", () => {
  it.each([
    ["ERROR: Error loading /x/vitest.config.ts\nReason: Cannot find module 'vitest/config'", true, "not-installed"],
    ["Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'vite'", false, "not-installed"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: EPERM: operation not permitted, open '/y/packages/config/vitest.mjs'", true, "sandbox-denied"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: EPERM: operation not permitted, open '/y'", false, "config-load"],
    ["ERROR: Error loading /x/vitest.config.mjs\nReason: boom", true, "config-load"],
    ["Segmentation fault", true, "other"],
  ] as const)("classifies %j (sandboxed %s) as %s", (output, sandboxed, kind) => {
    expect(knipFailureKind(output, sandboxed)).toBe(kind);
  });

  it("names the remedy for each kind and quotes nothing", () => {
    expect(knipFailureSentence("not-installed", "")).toBe("a configuration file imports a package that is not installed, so the dead-code engine could not load it; install the project's dependencies (npm, pnpm or yarn install) and re-run for plugin-resolved findings; the engine's own output is kept in the operator's log, not quoted here");
    expect(knipFailureSentence("not-installed", "", true)).toContain("so when the project's packages live at the repository root, audit from that root, which run-audit passes for each app it audits");
    expect(knipFailureSentence("sandbox-denied", "")).toContain("audit from the repository root");
    expect(knipFailureSentence("config-load", "")).toContain("failed to load");
    expect(knipFailureSentence("other", " (exit 2)")).toBe("the dead-code engine stopped with an error (exit 2) while loading or analysing the project; the engine's own output is kept in the operator's log, not quoted here");
  });
});
