import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { discoverWorkspaceInventory } from "../workspaces.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { resolveScanScope } from "./scan-scope.js";

// GitLab#3813: a workspace declaration that is there and was not read still declares, so the member linked into
// node_modules that it would have named is named in the report, with the declaration and why it was not read.
let base: string;
let dir: string;
const locked: string[] = [];
beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "harvey-unread-declaration-"));
  dir = join(base, "repo");
  mkdirSync(dir);
});
afterEach(() => {
  // A mode-000 fixture is made removable again whether its row passed or not.
  for (const path of locked.splice(0)) chmodSync(path, 0o755);
  rmSync(base, { recursive: true, force: true });
});

const put = (path: string, value: unknown, root = dir): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), typeof value === "string" ? value : JSON.stringify(value));
};
const link = (path: string, target: string): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  symlinkSync(target, join(dir, path));
};
const lock = (path: string, mode = 0): void => {
  locked.push(join(dir, path));
  chmodSync(join(dir, path), mode);
};
const git = (...args: string[]): void => {
  execFileSync("git", ["-C", dir, "-c", "user.email=a@example.test", "-c", "user.name=a", ...args], { stdio: "ignore" });
};
const commit = (): void => {
  git("init", "-q");
  git("add", "-A");
  git("commit", "-qm", "fixture");
};

const META = {
  client: "Fixture", subtitle: "Audit", date: "2026-12-29", commit: "fixture", auditor: "Harvey", confidential: true,
  overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Unread declaration", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
};

/** The scan's scope, the rows the configuration phase draws from it, and the page they reach. */
function scan(limits: { linkedMemberWork?: number; linkedMemberNow?: () => number } = {}) {
  const { scanDir, cleanup, unassessedAliases, unreadablePaths } = resolveScanScope(dir, { skipUnreadable: true, leaveOutWideDirectories: true, ...limits });
  try {
    const context = new MechanicalScanContext(scanDir, { unassessedAliases, unreadablePaths });
    const findings = runRegisteredConfigurationDetectors({ context }).findings.filter((finding) => /^M1-(ALIAS|UNREAD)-00$/.test(finding.id));
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
    const html = buildHtml(document);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    const reasons = Object.fromEntries(unassessedAliases.map((alias) => [alias.path, alias.reason]));
    // Read before the copy is removed.
    const staged = ["apps/linked", "nested/apps/linked"].filter((member) => existsSync(join(scanDir, member, "package.json")));
    return { reasons, html, staged };
  } finally {
    cleanup();
  }
}

const plainRow = (path: string): string => `Source alias ${path} resolves outside the selected source tree; its external population is not assessed`;
const rowFor = (path: string, unread: string): string =>
  `${plainRow(path)}. The search for workspace members was not complete, so whether this link is one is not known: ${unread}`;

function linkedMember(folder: string): void {
  put(`${folder}node_modules/linked/package.json`, { name: "linked", dependencies: { lodash: "*" } });
  link(`${folder}apps/linked`, "../node_modules/linked");
}

function expectNamed(unread: string, member = "nested/apps/linked"): void {
  const { reasons, html, staged } = scan();
  expect(staged).not.toContain(member);
  expect(reasons[member]).toBe(rowFor(member, unread));
  expect(html).toContain(esc(`${member} (${rowFor(member, unread)})`));
}

const DECLARATIONS = {
  "pnpm-workspace.yaml": "packages:\n  - apps/*\n",
  "package.json": JSON.stringify({ name: "nested", private: true, workspaces: ["apps/*"] }),
};
// The other declaring file of the folder, readable and declaring no members of its own.
const BESIDE = {
  "pnpm-workspace.yaml": ["package.json", JSON.stringify({ name: "nested" })],
  "package.json": ["pnpm-workspace.yaml", "minimumReleaseAge: 1440\n"],
} as const;
const FORMS: Record<string, { said: string; write: (file: keyof typeof DECLARATIONS) => void }> = {
  "the process may not read (mode 000)": {
    said: "the audit was not permitted to read it",
    write: (file) => {
      put(`nested/${file}`, DECLARATIONS[file]);
      lock(`nested/${file}`);
    },
  },
  "links out of the audited tree": {
    said: "it resolves outside the scanned target",
    write: (file) => {
      put("outside", DECLARATIONS[file], base);
      link(`nested/${file}`, "../../outside");
    },
  },
  "links to a target that is not there": {
    said: "it is a link to a target that is not there",
    write: (file) => link(`nested/${file}`, "gone"),
  },
  "links to itself": {
    said: "it is a link that loops",
    write: (file) => link(`nested/${file}`, file),
  },
  "is a folder": {
    said: "it is not a regular file (a FIFO, socket or device)",
    write: (file) => mkdirSync(join(dir, `nested/${file}`), { recursive: true }),
  },
};

describe("a nested workspace declaration that was not read (GitLab#3813)", () => {
  const root = process.getuid?.() === 0;
  for (const file of Object.keys(DECLARATIONS) as (keyof typeof DECLARATIONS)[]) {
    for (const [label, { said, write }] of Object.entries(FORMS)) {
      for (const beside of [false, true]) {
        const name = `nested/${file} that ${label}, ${beside ? `beside a readable ${BESIDE[file][0]}` : "alone in its folder"}: the linked member is named on the page`;
        // Root reads a mode-000 file, so the row has nothing to show there.
        it.skipIf(root && said.includes("permitted"))(`${name}${root ? " (skipped where the process is root)" : ""}`, () => {
          put("package.json", { name: "outer", private: true });
          linkedMember("nested/");
          if (beside) put(`nested/${BESIDE[file][0]}`, BESIDE[file][1]);
          write(file);
          expectNamed(`nested/${file} was not read (${said})`);
        });
      }
    }
  }

  for (const [file, text] of Object.entries(DECLARATIONS)) {
    it.skipIf(root)(`names the member when a tracked nested/${file} may not be read in a git repository`, () => {
      put("package.json", { name: "outer", private: true });
      put(".gitignore", "node_modules\n");
      linkedMember("nested/");
      put(`nested/${file}`, text);
      commit();
      lock(`nested/${file}`);
      expectNamed(`nested/${file} was not read (the audit was not permitted to read it)`);
    });
  }

  it("names the member when a tracked nested declaration links to an absent target in a git repository", () => {
    put("package.json", { name: "outer", private: true });
    put(".gitignore", "node_modules\n");
    linkedMember("nested/");
    link("nested/pnpm-workspace.yaml", "gone");
    commit();
    expectNamed("nested/pnpm-workspace.yaml was not read (it is a link to a target that is not there)");
  });

  it.skipIf(root)("names the links in scope when a folder that may declare them could not be listed", () => {
    put("package.json", { name: "outer", private: true });
    linkedMember("");
    put("nested/pnpm-workspace.yaml", DECLARATIONS["pnpm-workspace.yaml"]);
    lock("nested", 0o111);
    expectNamed("the folder nested was not searched (EACCES)", "apps/linked");
  });

  it("prints a folder name that holds a control character encoded, and no path of the scanned folder", () => {
    put("package.json", { name: "outer", private: true });
    linkedMember("a\u0007b/");
    link("a\u0007b/pnpm-workspace.yaml", "gone");
    const { reasons, html } = scan();
    expect(reasons["a\u0007b/apps/linked"]).toContain("a%07b/pnpm-workspace.yaml was not read");
    expect(reasons["a\u0007b/apps/linked"]).not.toContain(base);
    expect(html).toContain("a%07b/pnpm-workspace.yaml was not read");
    expect(html).not.toContain("a\u0007b");
    expect(html).not.toContain(base);
  });

  it("names three unread declarations in a row and counts the rest", () => {
    put("package.json", { name: "outer", private: true });
    linkedMember("");
    for (const folder of ["a", "b", "c", "d", "e"]) link(`${folder}/pnpm-workspace.yaml`, "gone");
    const list = ["a", "b", "c"].map((folder) => `${folder}/pnpm-workspace.yaml was not read (it is a link to a target that is not there)`).join("; ");
    expectNamed(`${list}; and 2 more`, "apps/linked");
  });

  it("reads a nested declaration that links to a file elsewhere in the audited tree", () => {
    put("package.json", { name: "outer", private: true });
    linkedMember("nested/");
    put("settings/shared.yaml", DECLARATIONS["pnpm-workspace.yaml"]);
    link("nested/pnpm-workspace.yaml", "../settings/shared.yaml");
    const { reasons, staged } = scan();
    expect(staged).toContain("nested/apps/linked");
    expect(reasons["nested/apps/linked"]).toBeUndefined();
  });

  it("names nothing for an unread declaration outside the scanned scope", () => {
    put("package.json", { name: "outer", private: true, workspaces: ["apps/*"] });
    linkedMember("");
    put(".gitignore", "node_modules\nscratch\n");
    commit();
    link("scratch/pnpm-workspace.yaml", "gone");
    const { reasons, staged } = scan();
    expect(staged).toContain("apps/linked");
    expect(reasons).toEqual({});
  });
});

describe("a root workspace declaration that was not read (GitLab#3813)", () => {
  for (const [label, why, write] of [
    ["links out of the audited tree", "it resolves outside the scanned target", () => {
      put("outside", DECLARATIONS["pnpm-workspace.yaml"], base);
      link("pnpm-workspace.yaml", "../outside");
    }],
    ["links to a target that is not there", "it is a link to a target that is not there", () => link("pnpm-workspace.yaml", "gone")],
    ["is not YAML", "it could not be parsed", () => put("pnpm-workspace.yaml", "packages: [\n")],
    ["gives packages as something else than a list", "its packages entry is not a list of strings", () => put("pnpm-workspace.yaml", "packages: 3\n")],
  ] as const) {
    it(`names the linked member on the page when the file ${label}`, () => {
      put("package.json", { name: "root", private: true });
      linkedMember("");
      write();
      expectNamed(`pnpm-workspace.yaml was not read (${why})`, "apps/linked");
    });
  }

  it("still follows package.json's patterns where pnpm-workspace.yaml links to nothing", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    linkedMember("");
    link("pnpm-workspace.yaml", "gone");
    const { reasons, staged } = scan();
    expect(staged).toContain("apps/linked");
    expect(reasons["apps/linked"]).toBeUndefined();
  });

  // GitLab#3901: a merge value that is not a mapping is reported.
  it("names the linked member on the page when a << key holds something that cannot be merged", () => {
    put("package.json", { name: "root", private: true });
    linkedMember("");
    put("pnpm-workspace.yaml", "<<: 3\n");
    expectNamed("pnpm-workspace.yaml was not read (it could not be parsed)", "apps/linked");
  });

  it("reads the linked member a root declares through a << key", () => {
    put("package.json", { name: "root", private: true });
    linkedMember("");
    put("pnpm-workspace.yaml", "b: &b {packages: [apps/*]}\n<<: *b\n");
    const { reasons, staged } = scan();
    expect(staged).toContain("apps/linked");
    expect(reasons).toEqual({});
  });
});

const rootOnly = process.getuid?.() === 0;
const LIMIT = "the search stopped at its limit of work or time";

// The characters of every string the scope's own module builds with Array#join, which is what a list of the folders above
// a path costs. The copy builds such lists too, one path at a time and keeping none, so its calls are left out.
function joinedWhileResolving(): { characters: number; reasons: Record<string, string> } {
  const join_ = Array.prototype.join;
  let characters = 0;
  const counting = function (this: unknown[], separator?: string): string {
    const out = join_.call(this, separator);
    // Reading a stack joins strings itself.
    Array.prototype.join = join_;
    // The third line of a stack is the caller.
    if (new Error().stack?.split("\n")[2]?.includes("scan-scope.ts:")) characters += out.length;
    Array.prototype.join = counting;
    return out;
  };
  Array.prototype.join = counting;
  try {
    const { cleanup, unassessedAliases } = resolveScanScope(dir, { skipUnreadable: true });
    cleanup();
    return { characters, reasons: Object.fromEntries(unassessedAliases.map((alias) => [alias.path, alias.reason])) };
  } finally {
    Array.prototype.join = join_;
  }
}

// 486-S1-1: the search over a deep tree costs its folders, not its paths or declaring folders times their depth.
describe("what the search builds over a deep tree (GitLab#3813)", () => {
  const DEPTH = 60;
  const chain = Array<string>(DEPTH).fill("d").join("/");

  it.skipIf(rootOnly)("builds no list of the folders above every tracked path when a folder could not be listed", () => {
    put("package.json", { name: "root", private: true });
    put(".gitignore", "node_modules\n");
    linkedMember("");
    for (let index = 0; index < 200; index += 1) put(`${chain}/f${index}`, "");
    put("sealed/pnpm-workspace.yaml", DECLARATIONS["pnpm-workspace.yaml"]);
    commit();
    lock("sealed", 0o111);
    const { characters, reasons } = joinedWhileResolving();
    expect(reasons["apps/linked"]).toBe(rowFor("apps/linked", "the folder sealed was not searched (EACCES)"));
    // A list of the folders above each of the 200 paths is over 700,000 characters.
    expect(characters).toBeLessThan(5_000);
  });

  it.skipIf(rootOnly)("names nothing for an unlisted folder that holds no tracked path, beside tracked names that start as it does", () => {
    put("package.json", { name: "root", private: true });
    put(".gitignore", "node_modules\nsealed\n");
    linkedMember("");
    put("sealed-notes/a", "");
    put("sealedz", "");
    commit();
    put("sealed/a", "");
    lock("sealed", 0o111);
    expect(scan().reasons).toEqual({});
  });

  it("asks once for each folder of a chain of declaring folders", () => {
    put("package.json", { name: "root", private: true });
    linkedMember("");
    for (let depth = 1; depth <= DEPTH; depth += 1) put(`${Array<string>(depth).fill("d").join("/")}/package.json`, { name: `d${depth}` });
    const { characters } = joinedWhileResolving();
    expect(characters).toBeLessThan(5_000);
  });

  it("charges the scope check, and says the search stopped when it uses up the limit", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    linkedMember("");
    for (let depth = 1; depth <= DEPTH; depth += 1) put(`${Array<string>(depth).fill("d").join("/")}/package.json`, { name: `d${depth}` });
    const { reasons, html, staged } = scan({ linkedMemberWork: 3_000 });
    expect(staged).toEqual([]);
    expect(reasons["apps/linked"]).toBe(rowFor("apps/linked", LIMIT));
    expect(html).toContain(esc(`apps/linked (${rowFor("apps/linked", LIMIT)})`));
  });

  it("says the search stopped when its deadline passes", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    linkedMember("");
    let calls = 0;
    const { reasons } = scan({ linkedMemberNow: () => (calls++ === 0 ? 0 : 61_000) });
    expect(reasons["apps/linked"]).toBe(rowFor("apps/linked", LIMIT));
  });
});

// 486-R1-1: a link that a declaration Harvey read names as a member is not said to be of unknown membership.
describe("a link beside an unread declaration (GitLab#3813)", () => {
  const broken = "test/broken/package.json was not read (it could not be parsed)";
  const page = (html: string, path: string, reason: string): void => expect(html).toContain(esc(`${path} (${reason})`));

  it("says it only of the link no read declaration names, where two paths lead to one declared member", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("node_modules/linked/package.json", { name: "linked" });
    put("node_modules/other/package.json", { name: "other" });
    link("apps/a", "../node_modules/linked");
    link("apps/b", "../node_modules/linked");
    link("vendor/again", "../node_modules/linked");
    link("vendor/other", "../node_modules/other");
    put("test/broken/package.json", "{");
    const { reasons, html } = scan();
    expect(reasons["apps/b"]).toBe(plainRow("apps/b"));
    expect(reasons["vendor/again"]).toBe(plainRow("vendor/again"));
    expect(reasons["vendor/other"]).toBe(rowFor("vendor/other", broken));
    page(html, "apps/b", plainRow("apps/b"));
    page(html, "vendor/other", rowFor("vendor/other", broken));
  });

  it.skipIf(rootOnly)("leaves it off a declared member whose own package.json may not be read", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    linkedMember("");
    lock("node_modules/linked/package.json");
    put("test/broken/package.json", "{");
    const { reasons, html } = scan();
    expect(reasons["apps/linked"]).toBe(plainRow("apps/linked"));
    page(html, "apps/linked", plainRow("apps/linked"));
    expect(html).not.toContain("whether this link is one is not known");
  });
});

describe("two root declarations that were not read (GitLab#3813)", () => {
  for (const [label, manifest, why, error] of [
    ["gives workspaces as something else than a list of strings", JSON.stringify({ name: "root", workspaces: [3] }), "its workspaces entry is not a list of strings", "package.json#workspaces must be a string array"],
    ["is not JSON", "{", "it could not be parsed", undefined],
  ] as const) {
    it(`names both where pnpm-workspace.yaml links to nothing and package.json ${label}`, () => {
      put("package.json", manifest);
      linkedMember("");
      link("pnpm-workspace.yaml", "gone");
      const gone = "it is a link to a target that is not there";
      expectNamed(`package.json was not read (${why}); pnpm-workspace.yaml was not read (${gone})`, "apps/linked");
      const reasons = discoverWorkspaceInventory(dir).observations.map((observation) => ("reason" in observation ? observation.reason : ""));
      expect(reasons).toContain(`pnpm-workspace.yaml could not be read: ${gone}`);
      if (error) expect(reasons).toContain(error);
    });
  }
});
