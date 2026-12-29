import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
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
const commit = (): void => {
  for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-qm", "fixture"]]) {
    execFileSync("git", ["-C", dir, "-c", "user.email=a@example.test", "-c", "user.name=a", ...args], { stdio: "ignore" });
  }
};

const META = {
  client: "Fixture", subtitle: "Audit", date: "2026-12-29", commit: "fixture", auditor: "Harvey", confidential: true,
  overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Unread declaration", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
};

/** The scan's scope, the rows the configuration phase draws from it, and the page they reach. */
function scan() {
  const { scanDir, cleanup, unassessedAliases, unreadablePaths } = resolveScanScope(dir, { skipUnreadable: true, leaveOutWideDirectories: true });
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

const rowFor = (path: string, unread: string): string =>
  `Source alias ${path} resolves outside the selected source tree; its external population is not assessed. The search for workspace members was not complete, so whether this link is one is not known: ${unread}`;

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
const FORMS: Record<string, { why: string; write: (file: keyof typeof DECLARATIONS) => void }> = {
  "the process may not read (mode 000)": {
    why: "the audit was not permitted to read it",
    write: (file) => {
      put(`nested/${file}`, DECLARATIONS[file]);
      lock(`nested/${file}`);
    },
  },
  "links out of the audited tree": {
    why: "it resolves outside the scanned target",
    write: (file) => {
      put("outside", DECLARATIONS[file], base);
      link(`nested/${file}`, "../../outside");
    },
  },
  "links to a target that is not there": {
    why: "it is a link to a target that is not there",
    write: (file) => link(`nested/${file}`, "gone"),
  },
  "links to itself": {
    why: "it is a link that loops",
    write: (file) => link(`nested/${file}`, file),
  },
  "is a folder": {
    why: "it is not a regular file (a FIFO, socket or device)",
    write: (file) => mkdirSync(join(dir, `nested/${file}`), { recursive: true }),
  },
};

describe("a nested workspace declaration that was not read (GitLab#3813)", () => {
  const root = process.getuid?.() === 0;
  for (const file of Object.keys(DECLARATIONS) as (keyof typeof DECLARATIONS)[]) {
    for (const [label, { why, write }] of Object.entries(FORMS)) {
      for (const beside of [false, true]) {
        const name = `nested/${file} that ${label}, ${beside ? `beside a readable ${BESIDE[file][0]}` : "alone in its folder"}: the linked member is named on the page`;
        // Root reads a mode-000 file, so the row has nothing to show there.
        it.skipIf(root && why.includes("permitted"))(`${name}${root ? " (skipped where the process is root)" : ""}`, () => {
          put("package.json", { name: "outer", private: true });
          linkedMember("nested/");
          if (beside) put(`nested/${BESIDE[file][0]}`, BESIDE[file][1]);
          write(file);
          expectNamed(`nested/${file} was not read (${why})`);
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

  // GitLab#3901: a member declared through a merge key that cannot be applied is not read as no members.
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
