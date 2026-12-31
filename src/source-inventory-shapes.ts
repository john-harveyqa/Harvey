// GitLab #3908: the generated trees the source inventory is compared on, before and after its link handling changes.
// Every shape is a description, written only where the caller asks, so the comparison (src/cli/inventory-superset.ts)
// and the pinned rows build the same trees. All of them are small: the growth they show is in links, not in bytes.

import { chmodSync, mkdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { pathIsTooLong } from "./fs-walk.js";

export interface TreeShape {
  /** Path under the audited root to text. A path starting `../` is outside it. */
  files: Record<string, string>;
  /** `[link path under the root, what it points to, as written]`. */
  links?: ReadonlyArray<readonly [string, string]>;
  /** Files written once the links are there, by a name that passes them: their own path can be too long to write to. */
  through?: Record<string, string>;
  /** Directories left mode 000, so the audit may not list them. */
  locked?: readonly string[];
  /** Audited by a link to the root whose path is this many bytes longer than the root's own. */
  longerRoot?: number;
}

/**
 * In a shape's paths, folders in folders whose path ends a few bytes short of the longest the system allows, so nothing
 * with a longer name than that can be opened in the last of them by its own path. In a link's text, UP leads from there
 * to the root.
 */
const DEEP = "<deep>";
const UP = "<up>";

function deepFolders(root: string): string {
  const longest = pathIsTooLong(`${root}/${"./".repeat(700)}`) ? 1023 : 4095;
  const length = longest - Buffer.byteLength(root) - "/x/.pnpm-store/".length - 40;
  const each = 100;
  const folders = Math.floor(length / (each + 1));
  return [...Array.from({ length: folders - 1 }, () => "a".repeat(each)), "a".repeat(length - (folders - 1) * (each + 1))].join("/");
}

/** Writes `shape` under `base/root` and returns that root. `unlock` must run before a tree with locked or deep folders can be removed. */
export function writeShape(base: string, shape: TreeShape): { root: string; unlock: () => void } {
  const root = join(base, "root");
  mkdirSync(root, { recursive: true });
  const deep = deepFolders(root);
  const placed = (text: string): string => text.replace(DEEP, deep).replace(UP, "../".repeat(deep.split("/").length));
  // What is too long to name by its own path is removed by the name that made it.
  const late: string[] = [];
  const write = (path: string, make: (absolute: string) => void): void => {
    const absolute = join(root, placed(path));
    mkdirSync(dirname(absolute), { recursive: true });
    make(absolute);
    if (pathIsTooLong(join(realpathSync.native(dirname(absolute)), basename(absolute)))) late.unshift(absolute);
  };
  for (const [path, content] of Object.entries(shape.files)) write(path, (absolute) => writeFileSync(absolute, content));
  for (const [at, to] of shape.links ?? []) write(at, (absolute) => symlinkSync(placed(to), absolute));
  for (const [path, content] of Object.entries(shape.through ?? {})) write(path, (absolute) => writeFileSync(absolute, content));
  const locked = (shape.locked ?? []).map((path) => join(root, path));
  for (const path of locked) chmodSync(path, 0o000);
  const entered = shape.longerRoot === undefined ? root : `${root}${"r".repeat(shape.longerRoot)}`;
  if (entered !== root) symlinkSync(root, entered);
  return {
    root: entered,
    unlock: () => {
      for (const path of locked) chmodSync(path, 0o755);
      for (const path of late) rmSync(path, { recursive: true, force: true });
    },
  };
}

const range = (length: number): number[] => Array.from({ length }, (_, index) => index);
const vite = JSON.stringify({ devDependencies: { vite: "1" } });
const source = "export const value = 1;\n";
// Vite's dist, coverage, and the two pnpm store folders; a composer.json beside it adds vendor.
const fiveOutputs = JSON.stringify({ devDependencies: { vite: "1" }, scripts: { test: "vitest run --coverage" }, packageManager: "pnpm@9" });

/** `links` links to one folder that holds `outputs` packages, each declaring a build output folder. */
export function flatProduct(links: number, outputs: number): TreeShape {
  return {
    files: { "package.json": "{}", ...Object.fromEntries(range(outputs).map((index) => [`real/p${index}/package.json`, vite])) },
    links: range(links).map((index) => [`l${index}`, "real"] as const),
  };
}

/** `folders` folders that each link to every other one, each with one declared dependency folder. */
export function linkMesh(folders: number): TreeShape {
  return {
    files: { "package.json": "{}", ...Object.fromEntries(range(folders).map((index) => [`m${index}/composer.json`, "{}"])) },
    links: range(folders).flatMap((from) => range(folders).filter((to) => to !== from).map((to) => [`m${from}/to${to}`, `../m${to}`] as const)),
  };
}

/** `levels` folders, each holding two links to the next; the last declares a dependency folder. */
export function doublingChain(levels: number): TreeShape {
  return {
    files: { "package.json": "{}", ...Object.fromEntries(range(levels).map((index) => [`d${index}/note.txt`, ""])), [`d${levels - 1}/composer.json`]: "{}" },
    links: range(levels - 1).flatMap((index) => ["a", "b"].map((name) => [`d${index}/${name}`, `../d${index + 1}`] as const)),
  };
}

const LONG = "k".repeat(60);

/**
 * 504-S1-1: a folder whose own path is near the longest the system allows, reached also by a short link. By its own path
 * nothing with a long name in it can be opened; by the link, the same entries open: a link out of the tree, one inside
 * it, one to a file outside, and a folder and a file that are really there. `within`: where the folder lies.
 */
export function deepFolder(within: "" | "x/.pnpm-store/"): TreeShape {
  return {
    files: {
      "package.json": "{}", "src/a.ts": source, "../outside/lib.ts": source, [`${within}${DEEP}/z.ts`]: source,
      ...(within ? { "pnpm-lock.yaml": "" } : {}),
    },
    links: [
      ["b/l", `../${within}${DEEP}`],
      [`b/l/out${LONG}`, `${UP}${within ? "../../" : ""}../outside`],
      [`b/l/in${LONG}`, `${UP}${within ? "../../" : ""}src`],
      [`b/l/file${LONG}.ts`, `${UP}${within ? "../../" : ""}../outside/lib.ts`],
    ],
    through: { [`b/l/own${LONG}.ts`]: source },
  };
}

/** 504-S1-1, second case: a folder only links reach, where the first link to it is itself at a very long name. */
export const firstNameTooLong: TreeShape = {
  files: { "package.json": "{}", "pnpm-lock.yaml": "", "x/.pnpm-store/real/sub/a.ts": source, "../outside/lib.ts": source, [`${DEEP}/z.ts`]: source },
  links: [[`${DEEP}/l`, `${UP}x/.pnpm-store/real`], ["b/l", "../x/.pnpm-store/real"], [`x/.pnpm-store/real/out${LONG}`, "../../../../outside"]],
};

/**
 * 504-S1-2: `folders` folders in a line, each linked to the next and every eighth twice, so the routes along it double
 * while the system follows them. The last declares a dependency folder.
 */
export function linkedLine(folders: number): TreeShape {
  return {
    files: { "package.json": "{}", ...Object.fromEntries(range(folders).map((index) => [`f${index}/note.txt`, ""])), [`f${folders - 1}/composer.json`]: "{}" },
    links: range(folders - 1).flatMap((index) => (index % 8 === 0 ? ["l", "m"] : ["l"]).map((name) => [`f${index}/${name}`, `../f${index + 1}`] as const)),
  };
}

// The four findings of PR 458's 458-S1-1 come from product code that swallows an error and takes `any`.
const PRODUCT_API = `export async function pay(input: any): Promise<void> {
  try {
    await fetch(input.url);
  } catch (error) {}
}
`;

/**
 * 458-S1-1: product code reached through a root link into a test folder, beside `padding` links to one folder of 20
 * packages that each declare five output or dependency folders.
 */
export function paddedTestLink(padding: number): TreeShape {
  return {
    files: {
      "package.json": "{}",
      "__tests__/real/api.ts": PRODUCT_API,
      ...Object.fromEntries(range(20).flatMap((index) => [
        [`pad/c${index}/composer.json`, "{}"],
        [`pad/c${index}/package.json`, fiveOutputs],
      ])),
    },
    links: [["app", "__tests__/real"], ...range(padding).map((index) => [`a/l${index}`, "../pad"] as const)],
  };
}

/** #2611: two route folders where one links to the other. `real` is the folder that holds the file. */
export function versionedRoutes(real: "v1" | "v2"): TreeShape {
  return {
    files: { "package.json": JSON.stringify({ dependencies: { next: "15" } }), [`app/api/${real}/users/route.ts`]: PRODUCT_API },
    links: [[`app/api/${real === "v1" ? "v2" : "v1"}`, real]],
  };
}

/** #2611: product code that only its link's name keeps out of the test paths. */
export const linkIntoTests: TreeShape = {
  files: { "package.json": "{}", "__tests__/app/pay.ts": PRODUCT_API },
  links: [["src/app", "../__tests__/app"]],
};

/** 458-S1-1, second case: the folder a link leads to is under a nested pnpm store, excluded at its own path. */
export const nestedPnpmStore: TreeShape = {
  files: { "package.json": "{}", "pnpm-lock.yaml": "", "x/.pnpm-store/real/api.ts": PRODUCT_API },
  links: [["app", "x/.pnpm-store/real"]],
};

/** 458-R1-1: a folder the audit may not list, met through `links` links. */
export function lockedUnderLinks(links: number): TreeShape {
  return {
    files: { "package.json": "{}", "src/a.ts": source, "real/locked/hidden.ts": source },
    links: range(links).map((index) => [`near/i${index}`, "../real"] as const),
    locked: ["real/locked"],
  };
}

/** #2611: an asset folder published through a link, beside a test file M8 has to find. */
export const publicAssets: TreeShape = {
  files: {
    "package.json": JSON.stringify({ devDependencies: { vitest: "3" } }),
    "assets/logo.svg": "<svg/>",
    "src/a.ts": source,
    "src/a.test.ts": "import { expect, it } from \"vitest\";\nimport { value } from \"./a.js\";\nit(\"is one\", () => expect(value).toBe(1));\n",
  },
  links: [["public/assets", "../assets"]],
};

/**
 * 458-R1-3: `apps` apps that each link one TypeScript library of `files` source files whose build writes declarations
 * and source maps. Seven apps and 400 files is the tree PR 458's limit tripped on.
 */
export function sharedLibrary(apps: number, files: number): TreeShape {
  // Long enough, and different enough, for the duplication engine to read each file and find no clone.
  const lines = (index: number): string => [
    `export function f${index}(a: number): number {`,
    ...range(8).map((step) => `  const v${index}_${step} = a * ${index + 2} + ${step * (index + 3)};`),
    `  return ${range(8).map((step) => `v${index}_${step}`).join(" + ")};`,
    "}",
    "",
  ].join("\n");
  return {
    files: {
      "package.json": "{}",
      "libs/shared/package.json": "{}",
      "libs/shared/tsconfig.json": JSON.stringify({
        compilerOptions: { types: [], outDir: "dist", rootDir: "src", declaration: true, declarationMap: true, sourceMap: true },
        include: ["src"],
      }),
      ...Object.fromEntries(range(files).map((index) => [`libs/shared/src/f${index}.ts`, lines(index)])),
      ...Object.fromEntries(range(apps).flatMap((index) => [
        [`apps/a${index}/package.json`, "{}"],
        [`apps/a${index}/index.ts`, `export const app${index} = ${index};\n`],
      ])),
    },
    links: range(apps).map((index) => [`apps/a${index}/src/shared`, "../../../libs/shared"] as const),
  };
}

const tsconfig = (outDir: string, include: readonly string[]): string =>
  JSON.stringify({ compilerOptions: { types: [], outDir, allowJs: true }, include, exclude: [] });

/** A folder `lib` reached also as `app/lib`, holding `files` and `links`: what it declares as output has files on disk. */
const linkedLibrary = (files: Record<string, string>, links: Record<string, string> = {}): TreeShape => ({
  files: { "package.json": "{}", ...Object.fromEntries(Object.entries(files).map(([path, text]) => [`lib/${path}`, text])) },
  links: [["app/lib", "../lib"], ...Object.entries(links).map(([at, to]) => [`lib/${at}`, to] as const)],
});

// Cut short, so TypeScript reads what it can and which files are compiled is not known: no declared output is left out.
const unreadTsconfig = "{ \"compilerOptions\": { \"types\": [], \"outDir\": \"built\" }, \"include\": [\"*.ts\"";
const includesDist = JSON.stringify({ compilerOptions: { types: [] }, include: ["dist", "*.ts"] });

/** The outputs a linked folder can declare, each with something in it. Only names on disk are compared. */
const linkedOutputs = {
  compilerInputsInTsOutput: linkedLibrary({ "tsconfig.json": tsconfig("gen", ["gen", "src"]), "gen/api.ts": source, "src/a.ts": source }),
  builtTsOutput: linkedLibrary({ "tsconfig.json": tsconfig("dist", ["src"]), "dist/a.js": "1;\n", "src/a.ts": source }),
  compilerInputsInViteOutput: linkedLibrary({ "package.json": vite, "tsconfig.json": JSON.stringify({ compilerOptions: { types: [] }, include: ["dist"] }), "dist/api.ts": source }),
  viteComposerCoverage: linkedLibrary({
    "package.json": fiveOutputs, "composer.json": "{}",
    "dist/out.js": "1;\n", "vendor/dep.ts": source, "coverage/lcov.info": "", ".pnpm-store/pkg/index.ts": source,
  }),
  unreadTsconfig: linkedLibrary({ "package.json": vite, "tsconfig.json": unreadTsconfig, "dist/api.ts": source, "built/api.ts": source, "a.ts": source }),
  // Only the linked file says that dist holds compiled source.
  tsconfigIsALink: linkedLibrary({ "package.json": vite, "settings.json": includesDist, "dist/api.ts": source }, { "tsconfig.json": "settings.json" }),
};

/**
 * A small tree of folders, configurations and links drawn from `seed`: links to folders and files, out of the root and
 * to nothing. Five folders and six links bound how many names the walk can give them.
 */
function randomLinkTree(seed: number): TreeShape {
  let state = (seed % 2_147_483_646) + 1;
  const next = (limit: number): number => {
    state = (state * 48_271) % 2_147_483_647;
    return Math.floor((state / 2_147_483_647) * limit);
  };
  const folders = ["a", "b", "c", "a/d", "b/e"];
  // Each pick is a configuration or a file, with what makes its declared output hold something.
  const contents: ReadonlyArray<Record<string, string | { linkTo: string }>> = [
    { "index.ts": source },
    { "package.json": vite, "dist/out.js": "1;\n" },
    { "package.json": JSON.stringify({ scripts: { test: "vitest run --coverage" } }), "coverage/lcov.info": "" },
    { "composer.json": "{}", "vendor/dep.ts": source },
    { "go.mod": "module x\n" },
    { "tsconfig.json": JSON.stringify({ compilerOptions: { types: [], outDir: "built" }, include: ["*.ts"] }), "built/out.js": "1;\n" },
    { "tsconfig.json": tsconfig("gen", ["gen", "*.ts"]), "gen/api.ts": source },
    { "vite.config.ts": "export default { build: { outDir: process.env.OUT } };\n" },
    { "vendor/dep.ts": source },
    { "dist/out.js": "1;\n" },
    { ".npmrc": "store-dir=store\n", "store/pkg.ts": source },
    { "package.json": vite, "tsconfig.json": unreadTsconfig, "dist/api.ts": source, "built/api.ts": source },
    { "package.json": vite, "settings.json": includesDist, "tsconfig.json": { linkTo: "settings.json" }, "dist/api.ts": source },
  ];
  const files: Record<string, string> = { "package.json": "{}", "../outside/lib.ts": source };
  const placed = new Map<string, string>();
  for (const folder of folders) {
    files[`${folder}/note.txt`] = "";
    for (let pick = next(4); pick > 0; pick--) {
      for (const [name, content] of Object.entries(contents[next(contents.length)]!)) {
        const path = `${folder}/${name}`;
        // The last pick of a name wins, whether it writes a file or a link there.
        placed.delete(path);
        delete files[path];
        if (typeof content === "string") files[path] = content;
        else placed.set(path, content.linkTo);
      }
    }
  }
  const links: Array<[string, string]> = [...placed];
  for (let index = 0; index < 6; index++) {
    const from = folders[next(folders.length)]!;
    const up = "../".repeat(from.split("/").length);
    const to = [
      `${up}${folders[next(folders.length)]!}`,
      `${up}${folders[next(folders.length)]!}`,
      `${up}${folders[next(folders.length)]!}`,
      `${up}${folders[next(folders.length)]!}/note.txt`,
      `${up}../outside`,
      "nothing-here",
    ][next(6)]!;
    links.push([`${from}/l${index}`, to]);
  }
  return { files, links };
}

/** The generated trees the comparison runs on unless it is given others. */
export function generatedShapes(seeds: number): ReadonlyArray<readonly [string, TreeShape]> {
  return [
    ["flat product, 8 links by 8 outputs", flatProduct(8, 8)],
    ["mesh of 4 folders", linkMesh(4)],
    ["doubling chain of 8 levels", doublingChain(8)],
    ["test-folder link with 24 padding links", paddedTestLink(24)],
    ["routes, v2 -> v1", versionedRoutes("v1")],
    ["routes, v1 -> v2", versionedRoutes("v2")],
    ["product folder linked into __tests__", linkIntoTests],
    ["link into a nested pnpm store", nestedPnpmStore],
    ["locked folder under links", lockedUnderLinks(3)],
    ["published asset folder", publicAssets],
    ["deep folder with a short link to it", deepFolder("")],
    ["deep folder in a nested pnpm store", deepFolder("x/.pnpm-store/")],
    ["folder first linked at a very long name", firstNameTooLong],
    // 504-S2-1: 30 bytes more leave the deep folder itself open and nothing in it, and 90 close the folder too.
    ...([30, 90] as const).flatMap((longerRoot) => ([["deep folder", deepFolder("")], ["deep folder in a nested pnpm store", deepFolder("x/.pnpm-store/")], ["folder first linked at a very long name", firstNameTooLong]] as const)
      .map(([name, shape]) => [`${name}, by a root ${longerRoot} bytes longer`, { ...shape, longerRoot }] as const)),
    ["line of 48 linked folders", linkedLine(48)],
    ["3 apps linking one library", sharedLibrary(3, 20)],
    ...Object.entries(linkedOutputs).map(([name, shape]): [string, TreeShape] => [`linked outputs: ${name}`, shape]),
    ...range(seeds).map((seed): [string, TreeShape] => [`random link tree, seed ${seed + 1}`, randomLinkTree(seed + 1)]),
  ];
}
