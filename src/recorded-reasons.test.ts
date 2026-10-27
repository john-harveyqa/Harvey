import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CLAIM_BASELINE } from "./unstructured-claims-baseline.js";
import {
  DEFAULT_ROOTS,
  attributeClaim,
  claimCounts,
  claimDrift,
  claimScopeMetrics,
  claimTotal,
  collectReasons,
  censusScope,
  collectSources,
  issueSources,
  markNewClaims,
  parseRecordedReasons,
  reasonKind,
  revalidateReasons,
  subsystemDrift,
  validateRecordedReason,
  watchedPaths,
  type ParsedReason,
  type SourceText,
} from "./recorded-reasons.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Read in a hook, not while collecting (#1490): a throw at collection leaves no test to fail.
// A file-level beforeEach, not beforeAll (#1490): Stryker's Vitest runner reads a hook failure off a test's enclosing
// describe, so a failing top-level beforeAll leaves every test Skipped and the mutant Survived.
let reasonsForCensus: ParsedReason[];
let censusRead = false;
beforeEach(() => { if (!censusRead) { reasonsForCensus = collectReasons(DEFAULT_ROOTS, REPO_ROOT); censusRead = true; } });

const CLAIM = "REASON: the shared source loader does not read .svelte/.vue/.astro";
const EMPIRICAL_KIND = "KIND: empirical";
const DECISIONAL_KIND = "KIND: decisional";
const PROVENANCE = "PROVENANCE: MEASURED 2026-07-25";
const FALSIFIER = 'FALSIFIER: grep -Eq "svelte" src/detectors/load-sources.ts';
const OWNER = "OWNER: operator";
const DECISION = "DECISION: docs/design/infrastructure-out-of-scope.md (#886)";

const FALSIFIER_TIER = "FALSIFIER-TIER: lighthouse";

const EMPIRICAL = [CLAIM, EMPIRICAL_KIND, PROVENANCE, FALSIFIER];
const DECISIONAL = [CLAIM, DECISIONAL_KIND, PROVENANCE, OWNER, DECISION];
const LIVE_EMPIRICAL = [CLAIM, EMPIRICAL_KIND, PROVENANCE, FALSIFIER, FALSIFIER_TIER];

const block = (lines: string[], prefix = "// ") => lines.map((l) => prefix + l).join("\n");

function one(lines: string[], prefix?: string): ParsedReason {
  const [first] = parseRecordedReasons(block(lines, prefix), "f.ts");
  if (!first) throw new Error("no reason block parsed");
  return first;
}

const statuses = (rows: { status: string }[]) => rows.map((r) => r.status);
const POSITIVE_REGISTER = ["Verified", "live"].join(" ");
const NEGATIVE_REGISTER = ["un", "verified"].join("");

const untriagedClaims = (sources: SourceText[], reasons: ParsedReason[]) => claimScopeMetrics(sources, reasons).accepted;

describe("parseRecordedReasons", () => {
  it("reads a block out of a TS comment, a Markdown quote and an HTML comment alike", () => {
    for (const prefix of ["// ", "> ", "<!-- ", "  * ", "| "]) {
      expect(one(EMPIRICAL, prefix).fields.KIND).toBe("empirical");
    }
  });

  it("closes a block at a blank line so following prose is never absorbed", () => {
    const reasons = parseRecordedReasons(`${block(EMPIRICAL)}\n\n// OWNER: nobody\n`, "f.ts");
    expect(reasons).toHaveLength(1);
    expect(reasons[0]?.fields.OWNER).toBeUndefined();
  });

  it("reports a mistyped field rather than dropping it — a silently ignored FALSIFER: is a reason with no falsifier", () => {
    const r = one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFER: grep -q x src/"]);
    expect(r.parseErrors.join()).toContain("unknown field FALSIFER");
    expect(validateRecordedReason(r).join()).toContain("FALSIFIER: missing");
  });

  it("ignores a fenced Markdown block — documenting the convention is not recording a reason", () => {
    const md = `text\n\`\`\`\n${EMPIRICAL.join("\n")}\n\`\`\`\n`;
    expect(parseRecordedReasons(md, "doc.md")).toEqual([]);
    expect(parseRecordedReasons(md, "code.ts")).toHaveLength(1);
  });

  it("starts a new block on a second REASON: without swallowing the first", () => {
    expect(parseRecordedReasons(`${block(EMPIRICAL)}\n${block(DECISIONAL)}`, "f.ts")).toHaveLength(2);
  });
});

describe("validateRecordedReason — the empirical/decisional split is structural", () => {
  it("accepts a well-formed reason of either kind", () => {
    expect(validateRecordedReason(one(EMPIRICAL))).toEqual([]);
    expect(validateRecordedReason(one(DECISIONAL))).toEqual([]);
  });

  it("rejects an empirical reason with no falsifier — that is what makes a claim permanent", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE])).join()).toContain("unfalsifiable and therefore permanent");
  });

  it("rejects a placeholder falsifier, which would satisfy the gate while re-testing nothing", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: TBD"])).join()).toContain("placeholder");
  });

  it("REFUSES a falsifier on a decisional reason — re-running a command against a human ruling is a category error", () => {
    expect(validateRecordedReason(one([...DECISIONAL, FALSIFIER])).join()).toContain("refused on a decisional reason");
  });

  it("requires an owner and a decision record on a decisional reason", () => {
    const errors = validateRecordedReason(one([CLAIM, DECISIONAL_KIND, PROVENANCE])).join();
    expect(errors).toContain("OWNER: missing");
    expect(errors).toContain("DECISION: missing");
  });

  it("requires a dated MEASURED/TRIED/ASSUMED tag — an undated claim cannot be aged", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, "PROVENANCE: measured recently", FALSIFIER])).join()).toContain("MEASURED|TRIED|ASSUMED YYYY-MM-DD");
  });

  it("requires the kind to be declared at all", () => {
    expect(validateRecordedReason(one([CLAIM, PROVENANCE, FALSIFIER])).join()).toContain("KIND: must be");
  });

  it("accepts a live-only empirical reason whose FALSIFIER-TIER names a registered tier (#1072)", () => {
    expect(validateRecordedReason(one(LIVE_EMPIRICAL))).toEqual([]);
  });

  it("rejects a FALSIFIER-TIER outside the registered set — a typo would make the falsifier silently always-skipped", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, FALSIFIER, "FALSIFIER-TIER: not-a-tier"])).join()).toContain("not a registered live tier");
  });

  it("REFUSES FALSIFIER-TIER on a decisional reason — it qualifies a FALSIFIER the reason must not carry", () => {
    expect(validateRecordedReason(one([...DECISIONAL, FALSIFIER_TIER])).join()).toContain("FALSIFIER-TIER: refused on a decisional reason");
  });

  it("rejects a <placeholder> in an offline falsifier — the shell reads it as a redirect, so it can never exit 0 (#1072)", () => {
    const errors = validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: pnpm quick-scan --dir <some-clone> | grep -q csrf"])).join();
    expect(errors).toContain("HARVEY_FALSIFIER_SOME_CLONE");
    expect(errors).toContain("input redirect");
  });

  it("allows a <placeholder> once the reason declares the tier that supplies it", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: pnpm quick-scan --dir <some-clone>", FALSIFIER_TIER]))).toEqual([]);
  });

  it("does not mistake shell syntax for a placeholder", () => {
    expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: grep -q x src/a.ts < /dev/null 2>&1"]))).toEqual([]);
  });
});

// #1646 — a falsifier that answers differently depending on WHO RAN IT re-tests nothing. MEASURED
// 2026-07-31: `src/disclosure-venue.ts`'s shipped `grep -qv` exited 1 (blocker holds) under the
// `sh -c` --revalidate uses and 0 (blocker GONE) under a Claude Code agent shell, on the same tree.
describe("a falsifier must not invert a shadowed bare grep (#1646)", () => {
  const withFalsifier = (cmd: string) => validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, `FALSIFIER: ${cmd}`])).join();

  it("REFUSES `grep -qv` — the exact form that measured 1 under sh -c and 0 under the agent shell", () => {
    expect(withFalsifier("grep -qv '\\.test\\.ts$' /tmp/x.txt && exit 1 || exit 0")).toContain("inverts a BARE `grep`");
  });

  it("REFUSES the split `-q -v` and the long `--invert-match` forms — a ban on one spelling is not a ban", () => {
    expect(withFalsifier("grep -q -v beta /tmp/x.txt")).toContain("inverts a BARE `grep`");
    expect(withFalsifier("grep --invert-match beta /tmp/x.txt > /tmp/y.txt; test -s /tmp/y.txt")).toContain("inverts a BARE `grep`");
  });

  it("allows `git grep`, `command grep` and an absolute path — the shell function shadows the bare word only", () => {
    expect(withFalsifier("git grep -q x -- ':(glob,exclude)src/**/*.test.ts'")).toEqual("");
    expect(withFalsifier("command grep -qv beta /tmp/x.txt")).toEqual("");
    expect(withFalsifier("/usr/bin/grep -qv beta /tmp/x.txt")).toEqual("");
  });

  it("allows an inverting grep inside `sh -c '…'` — a new process inherits no zsh function", () => {
    expect(withFalsifier("sh -c 'grep -qv beta /tmp/x.txt && exit 1 || exit 0'")).toEqual("");
  });

  it("does not fire on a non-inverting grep, however many flags it carries", () => {
    expect(withFalsifier("grep -rlE '^ *//' --include='*.ts' src > /tmp/x.txt; grep -q . /tmp/x.txt")).toEqual("");
    expect(withFalsifier("grep -c beta /tmp/x.txt")).toEqual("");
  });
});

// #1647 — git matches pathspecs with WM_PATHNAME off, so `**/` demands an intervening directory.
// A checkout probe showed the bare form omitted every top-level `src/*.ts`; the falsifier written on
// it answered "still blocked" with a production importer planted at src/__probe.ts.
describe("a `**` git pathspec needs :(glob) magic (#1647)", () => {
  const withFalsifier = (cmd: string) => validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, `FALSIFIER: ${cmd}`])).join();

  it("REFUSES the bare `src/**/*.ts` that silently skipped the top level", () => {
    expect(withFalsifier("git grep -q calibration-fixture -- 'src/**/*.ts' ':!src/**/*.test.ts'")).toContain("without `:(glob)` magic");
  });

  it("REFUSES a `**` exclusion that lacks the magic even when the inclusion carries it", () => {
    expect(withFalsifier("git grep -q x -- ':(glob)src/**/*.ts' ':!src/**/*.test.ts'")).toContain("without `:(glob)` magic");
  });

  it("allows the magic form, and does not police `**` outside a git command", () => {
    expect(withFalsifier("git grep -q x -- ':(glob)src/**/*.ts' ':(glob,exclude)src/**/*.test.ts'")).toEqual("");
    expect(withFalsifier("pnpm exec vitest run 'src/**/*.test.ts'")).toEqual("");
  });
});

// #1319 — the four falsified claims (#951, #957, #52, #873) were all impossibility assertions over
// an untested basis. PROVENANCE already records whether anyone looked, so the rule is checkable.
describe("a budget limit must not borrow impossibility's vocabulary (#1319)", () => {
  const IMPOSSIBLE = "REASON: a full pull of the stack is out of reach for this pass";
  const ASSUMED = "PROVENANCE: ASSUMED 2026-07-27";

  it("REFUSES impossibility vocabulary on a reason nobody tested", () => {
    const errors = validateRecordedReason(one([IMPOSSIBLE, EMPIRICAL_KIND, ASSUMED, FALSIFIER])).join();
    expect(errors).toContain('says "out of reach" on an ASSUMED provenance');
    expect(errors).toContain("ask it as a question");
  });

  it("catches it on a decisional reason too — the register is the defect, not the kind", () => {
    expect(validateRecordedReason(one([IMPOSSIBLE, DECISIONAL_KIND, ASSUMED, OWNER, DECISION])).join()).toContain("#1319");
  });

  it("accepts the same claim once someone has gone and looked", () => {
    expect(validateRecordedReason(one([IMPOSSIBLE, EMPIRICAL_KIND, PROVENANCE, FALSIFIER]))).toEqual([]);
  });

  it("accepts an untested reason that names the real constraint instead of asserting the world forbids it", () => {
    const budget = "REASON: not attempted this round — the pull is ~20s and the stand-up is documented in docs/design/m7-chrome-provisioning.md";
    expect(validateRecordedReason(one([budget, EMPIRICAL_KIND, ASSUMED, FALSIFIER]))).toEqual([]);
  });
});

// #1319 — "that path is supervised" silently terminated acceptance criteria in #945/#1056/#472/#381,
// while no executor has ever recorded being refused. Supervision awaits a human, so it is decisional,
// and the DECISION must say where the human was asked.
describe("a supervised path produces a relay, not a silent close (#1319)", () => {
  const BLOCKED = "REASON: the CI wiring is not done because .github/workflows/ is supervised and needs operator approval";
  const DEPENDENCY_BLOCKED = "REASON: package.json is sensitive and requires operator approval";

  it("REFUSES the blocker as empirical — no command re-tests whether the operator approved", () => {
    expect(validateRecordedReason(one([BLOCKED, EMPIRICAL_KIND, PROVENANCE, FALSIFIER])).join()).toContain("produces a RELAY, never a silent stop");
  });

  it("REFUSES a DECISION that names no venue — a relay nobody can find is the silent close", () => {
    expect(validateRecordedReason(one([BLOCKED, DECISIONAL_KIND, PROVENANCE, OWNER, "DECISION: asked the operator"])).join()).toContain("names no venue");
  });

  // The venue rule first shipped as /#\d+|\//, where any slash at all counted — so "pending a
  // go/no-go" satisfied it, which is precisely the relay-with-no-venue the rule exists to refuse.
  it("REFUSES a DECISION whose only path-like token is a slash inside a word", () => {
    expect(validateRecordedReason(one([BLOCKED, DECISIONAL_KIND, PROVENANCE, OWNER, "DECISION: pending a go/no-go"])).join()).toContain("names no venue");
  });

  it("accepts the blocker once it is decisional and points at the issue the question is recorded on", () => {
    expect(validateRecordedReason(one([BLOCKED, DECISIONAL_KIND, PROVENANCE, OWNER, "DECISION: #1319"]))).toEqual([]);
  });

  it("accepts a decision-record path as the venue too", () => {
    expect(validateRecordedReason(one([BLOCKED, DECISIONAL_KIND, PROVENANCE, OWNER, "DECISION: docs/design/recorded-reasons.md"]))).toEqual([]);
  });

  // The live false-positive this guard has to survive: src/cli/validate-conservation.test.ts's two
  // reasons name .github/workflows/ci.yml while describing which job runs a file, not citing
  // supervision at all.
  it("leaves a reason that merely mentions a supervised path alone", () => {
    const mentions = "REASON: this block needs HARVEY_CONSERVATION_E2E, which only .github/workflows/conservation.yml sets";
    expect(validateRecordedReason(one([mentions, EMPIRICAL_KIND, PROVENANCE, FALSIFIER]))).toEqual([]);
  });

  // The harder half, and the one the first cut of this check got wrong: supervision vocabulary and a
  // supervised path BOTH present, one clause apart, with the path cited as a reference rather than
  // named as the blocker. Co-occurrence cannot tell this from BLOCKED above.
  it("leaves a supervised path CITED as the record of a ruling alone, supervision vocabulary and all", () => {
    const cites = "REASON: the source loader does not read .svelte files; the scope rationale and the operator ruling behind it are recorded in docs/design/infrastructure-out-of-scope.md";
    expect(validateRecordedReason(one([cites, EMPIRICAL_KIND, PROVENANCE, FALSIFIER]))).toEqual([]);
  });

  it("still fires when the blocker names a file inside the supervised directory", () => {
    const named = "REASON: the CI wiring is not done because the .github/workflows/ci.yml job is supervised";
    expect(validateRecordedReason(one([named, EMPIRICAL_KIND, PROVENANCE, FALSIFIER])).join()).toContain("produces a RELAY, never a silent stop");
  });

  it.each([
    "package.json",
    "packages/api/package.json",
    "pnpm-lock.yaml",
    "requirements-prod.txt",
    ".nvmrc",
    ".pre-commit-config.yaml",
    "uv.lock",
    "deno.lock",
    "deno.json",
    "Package.swift",
    "Package.resolved",
    "pubspec.yaml",
    "pubspec.lock",
    "go.work",
    "go.work.sum",
    "gradle/libs.versions.toml",
    "deps.edn",
    "flake.lock",
    "pnpm-workspace.yaml",
    "epic-builder-web/pnpm-workspace.yaml",
    "environment.yml",
    "setup.py",
    "setup.cfg",
    "build.sbt",
    "Podfile",
    "Cartfile",
    "Cartfile.resolved",
    "paket.dependencies",
    "paket.references",
    "Project.toml",
    "Manifest.toml",
    "pylock.toml",
    ".terraform.lock.hcl",
    "gradle/wrapper/gradle-wrapper.properties",
    "constraints-prod.txt",
    "stack.yaml",
    "cabal.project",
    "package.yaml",
    "service.cabal",
    "versions.tf",
    "providers.tf",
    "elm.json",
    "shard.yml",
    "rebar.config",
    "build.zig.zon",
    "Brewfile",
    "Mintfile",
    "gleam.toml",
    "dune-project",
    "service.opam",
    "cpanfile",
    "Makefile.PL",
    "service-1.0.rockspec",
    "devbox.json",
    "dub.sdl",
    "v.mod",
    "project.assets.json",
    "gradle.properties",
    "DESCRIPTION",
    "service.nimble",
    "haxelib.json",
    "CMakeLists.txt",
    "meson.build",
    "subprojects/codec.wrap",
    "Packages/manifest.json",
    "Directory.Build.props",
    "Directory.Build.targets",
    "service.gemspec",
    "tox.ini",
    "meta.yaml",
    ".gitmodules",
    "package.xml",
    "Chart.yaml",
    "metadata.rb",
    "Berksfile",
    "Puppetfile",
    "Policyfile.rb",
    "spack.yaml",
    "galaxy.yml",
    "debian/control",
    "service.spec",
    "APKBUILD",
    "PKGBUILD",
    ".buckconfig",
    "pants.toml",
  ])(
    "REFUSES an empirical dependency-policy blocker for %s (#2018)",
    (path) => {
      const blocked = `REASON: ${path} is sensitive and requires operator approval`;
      expect(validateRecordedReason(one([blocked, EMPIRICAL_KIND, PROVENANCE, FALSIFIER])).join()).toContain("produces a RELAY, never a silent stop");
    },
  );

  it("accepts the package blocker as a decisional relay with a findable venue (#2018)", () => {
    expect(validateRecordedReason(one([DEPENDENCY_BLOCKED, DECISIONAL_KIND, PROVENANCE, OWNER, "DECISION: #2018"]))).toEqual([]);
  });

  it("leaves a measured reason that merely cites a package file alone (#2018)", () => {
    const cites = "REASON: the measured resolver reads package.json; the operator approval policy is recorded in AGENTS.md";
    expect(validateRecordedReason(one([cites, EMPIRICAL_KIND, PROVENANCE, FALSIFIER]))).toEqual([]);
  });

  it.each(["src/lock-manager.ts", "public/manifest.json", "src/versioning.md"])(
    "does not classify a similarly named non-dependency path as dependency policy: %s",
    (path) => {
      const ordinary = `REASON: ${path} is sensitive and requires operator approval`;
      expect(validateRecordedReason(one([ordinary, EMPIRICAL_KIND, PROVENANCE, FALSIFIER]))).toEqual([]);
    },
  );
});

describe("revalidateReasons — seeded proof that the gate fires on a reason whose blocker is gone", () => {
  it("flags a reason STALE when its falsifier now exits 0", () => {
    const rows = revalidateReasons([one(EMPIRICAL)], () => ({ code: 0, output: "src/detectors/load-sources.ts" }));
    expect(statuses(rows)).toEqual(["STALE"]);
    expect(rows[0]?.detail).toContain("the blocker is GONE");
  });

  it("leaves a reason alone while its falsifier still exits non-zero", () => {
    expect(statuses(revalidateReasons([one(EMPIRICAL)], () => ({ code: 1, output: "" })))).toEqual(["holds"]);
  });

  it("calls out a falsifier that could not run instead of reading its non-zero exit as 'still blocked'", () => {
    expect(statuses(revalidateReasons([one(EMPIRICAL)], () => ({ code: 127, output: "sh: grrep: not found" })))).toEqual(["UNVERIFIABLE"]);
    expect(statuses(revalidateReasons([one(EMPIRICAL)], () => ({ code: null, output: "" })))).toEqual(["UNVERIFIABLE"]);
  });

  it("never runs a command for a decisional reason", () => {
    const rows = revalidateReasons([one(DECISIONAL)], () => {
      throw new Error("a decisional reason must not be re-tested by command");
    });
    expect(rows).toEqual([]);
  });

  it("SKIPS a live-only falsifier when its tier is unavailable — disclosed and counted, never run (#1072)", () => {
    const rows = revalidateReasons([one(LIVE_EMPIRICAL)], () => {
      throw new Error("a live-only falsifier must not run when its tier is unavailable");
    });
    expect(statuses(rows)).toEqual(["SKIPPED-LIVE"]);
    expect(rows[0]?.detail).toContain("lighthouse");
  });

  it("runs a live-only falsifier once its tier is declared available, and reads its exit like any other", () => {
    const available = new Set(["lighthouse"]);
    expect(statuses(revalidateReasons([one(LIVE_EMPIRICAL)], () => ({ code: 1, output: "" }), available))).toEqual(["holds"]);
    expect(statuses(revalidateReasons([one(LIVE_EMPIRICAL)], () => ({ code: 0, output: "" }), available))).toEqual(["STALE"]);
  });

  describe("<placeholder> bindings on a live-tier falsifier (#1072)", () => {
    const PLACEHOLDER_FALSIFIER = [CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: pnpm quick-scan --dir <some-clone> | grep -q csrf", FALSIFIER_TIER];
    const available = new Set(["lighthouse"]);

    it("refuses to run an unbound placeholder — executing it verbatim exits non-zero and reads as 'the blocker holds'", () => {
      const rows = revalidateReasons([one(PLACEHOLDER_FALSIFIER)], () => {
        throw new Error("an unbound placeholder must not reach the shell");
      }, available);
      expect(statuses(rows)).toEqual(["UNVERIFIABLE"]);
      expect(rows[0]?.detail).toContain("HARVEY_FALSIFIER_SOME_CLONE");
    });

    // #1260: the value travels as environment data and the program expands it quoted, so the shell
    // never parses the value. The row still shows the bound command a person would type.
    it("binds the value as environment data the program expands quoted, never as program text", () => {
      let ran = "";
      let env: Record<string, string> = {};
      const value = "/clones/super red$hat`x`'q'";
      const rows = revalidateReasons([one(PLACEHOLDER_FALSIFIER)], (program, bindings) => {
        ran = program;
        env = bindings;
        return { code: 1, output: "" };
      }, available, () => value);
      expect(ran).toBe('pnpm quick-scan --dir "$HARVEY_FALSIFIER_SOME_CLONE" | grep -q csrf');
      expect(env).toEqual({ HARVEY_FALSIFIER_SOME_CLONE: value });
      expect(statuses(rows)).toEqual(["holds"]);
      expect(rows[0]?.detail).toContain(String.raw`--dir '/clones/super red$hat` + "`x`" + String.raw`'\''q'\''' | grep -q csrf`);
    });

    it("leaves a plain value unquoted in the shown command and reads `$&` in a value literally", () => {
      const plain = revalidateReasons([one(PLACEHOLDER_FALSIFIER)], () => ({ code: 1, output: "" }), available, () => "/clones/plain");
      expect(plain[0]?.detail).toContain("pnpm quick-scan --dir /clones/plain | grep -q csrf");
      const pattern = revalidateReasons([one(PLACEHOLDER_FALSIFIER)], () => ({ code: 1, output: "" }), available, () => "a$&b");
      expect(pattern[0]?.detail).toContain("--dir 'a$&b' |");
    });

    it("refuses to run a placeholder the author quoted, in either quote style", () => {
      for (const quoted of ['"<some-clone>"', "'<some-clone>'"]) {
        const reason = one([CLAIM, EMPIRICAL_KIND, PROVENANCE, `FALSIFIER: test -d ${quoted}`, FALSIFIER_TIER]);
        expect(validateRecordedReason(reason).join()).toContain("stand inside quotes (#1260)");
        const rows = revalidateReasons([reason], () => {
          throw new Error("a quoted placeholder must not reach the shell");
        }, available, () => "/clones/x");
        expect(statuses(rows)).toEqual(["UNVERIFIABLE"]);
      }
      // A quote that closes before the placeholder, or an escaped quote, leaves it bare.
      expect(validateRecordedReason(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, String.raw`FALSIFIER: grep -q "x" <some-clone> && echo \"ok`, FALSIFIER_TIER]))).toEqual([]);
    });

    it("names the bindings the live run will need when the tier is unavailable", () => {
      const rows = revalidateReasons([one(PLACEHOLDER_FALSIFIER)], () => ({ code: 1, output: "" }));
      expect(statuses(rows)).toEqual(["SKIPPED-LIVE"]);
      expect(rows[0]?.detail).toContain("HARVEY_FALSIFIER_SOME_CLONE");
    });
  });
});

describe("subsystemDrift — catches the #1035 shape without re-running anything", () => {
  let withTouches: ParsedReason;
  beforeAll(() => { withTouches = one([...EMPIRICAL, "TOUCHES: src/detectors/load-sources.ts"]); });

  it("reports a reason whose referenced subsystem moved after the reason was recorded", () => {
    const rows = subsystemDrift([withTouches], () => ["abc1234", "def5678"]);
    expect(rows[0]?.detail).toContain("2 commit(s) landed on src/detectors/load-sources.ts");
  });

  it("stays quiet when the subsystem has not moved", () => {
    expect(subsystemDrift([withTouches], () => [])).toEqual([]);
  });

  // #1246 — the alternative was making TOUCHES mandatory, which would fail the three planted
  // negative controls in reasons-drift.yml structurally and stop them proving anything.
  it("watches a reason that declared no TOUCHES, by deriving the paths its falsifier names", () => {
    const rows = subsystemDrift([one(EMPIRICAL)], () => ["abc1234"], (p) => p === "src/detectors/load-sources.ts");
    expect(rows[0]?.detail).toContain("src/detectors/load-sources.ts");
  });
});

describe("watchedPaths — declared TOUCHES plus whatever the falsifier already names (#1246)", () => {
  const all = () => true;

  it("keeps only tokens that exist here, so a <placeholder> and a /tmp scratch path drop out", () => {
    const r = one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: pnpm quick-scan --dir <clone> --out /tmp/x.json && grep -q y src/scan/leftover-auth.ts", FALSIFIER_TIER]);
    expect(watchedPaths(r, (p) => p === "src/scan/leftover-auth.ts")).toEqual(["src/scan/leftover-auth.ts"]);
  });

  it("ignores node_modules — a path outside this repo's history can only ever report zero commits", () => {
    expect(watchedPaths(one([CLAIM, EMPIRICAL_KIND, PROVENANCE, "FALSIFIER: test -d node_modules/vitest/dist"]), all)).toEqual([]);
  });

  it("unions the declared paths with the derived ones rather than letting either win", () => {
    const r = one([...EMPIRICAL, "TOUCHES: docs/design/m6-simplification-eval.md"]);
    expect(watchedPaths(r, all).sort()).toEqual(["docs/design/m6-simplification-eval.md", "src/detectors/load-sources.ts"]);
  });

  it("rejects a declared path that is not in the checkout — git log on a typo is silent forever", () => {
    const r = one([...EMPIRICAL, "TOUCHES: src/detectors/loadsources.ts"]);
    expect(validateRecordedReason(r, () => false).join()).toContain("is not a path in this checkout");
  });
});

describe("untriagedClaims — the claims outside every block, counted rather than assumed clean (#1246)", () => {
  const source = (text: string) => [{ file: "doc.md", text }];

  it("counts a standing claim that no block covers", () => {
    const rows = untriagedClaims(source("M6 cannot be scored by the corpus.\n"), []);
    expect(rows).toEqual([{ file: "doc.md", line: 1, text: "M6 cannot be scored by the corpus." }]);
  });

  it("does not re-count a claim that has already been triaged into a block", () => {
    const text = `${block(EMPIRICAL, "")}\n`;
    expect(untriagedClaims([{ file: "doc.md", text }], parseRecordedReasons(text, "doc.md"))).toEqual([]);
  });

  it("skips fenced code — a sample command is not a claim about the world", () => {
    expect(untriagedClaims(source("```\ngrep -q 'cannot' x\n```\n"), [])).toEqual([]);
  });

  it("adds the exact case-insensitive positive-register phrase without broadening to bare or near variants (#1410)", () => {
    const text = [
      `${POSITIVE_REGISTER} against the retained fixture.`,
      `${POSITIVE_REGISTER.toUpperCase()} against the second fixture.`,
      "verified against the fixture",
      "verified-live against the fixture",
      "verified  live against the fixture",
      "verified lively against the fixture",
      `${NEGATIVE_REGISTER} live against the fixture`,
      "reverified live against the fixture",
    ].join("\n");
    const metrics = claimScopeMetrics(source(text), []);

    expect(metrics.acceptedVerifiedLive).toBe(2);
    expect(metrics.accepted.map((row) => row.line)).toEqual([1, 2, 7]);
  });

  it("reaches the real #1304 source claim through the production source walk", () => {
    const sources = collectSources(["src/detectors/bundle-stats.ts"], REPO_ROOT);
    const reasons = sources.flatMap(({ file, text }) => parseRecordedReasons(text, file));
    const metrics = claimScopeMetrics(sources, reasons);

    expect(metrics.acceptedVerifiedLive).toBeGreaterThan(0);
    expect(metrics.accepted.filter((row) => row.text.includes("#1304"))).toEqual([
      expect.objectContaining({ file: "src/detectors/bundle-stats.ts", line: 23 }),
    ]);
  });

  it("reports the source boundary and rejected code-line population from the same traversal", () => {
    const sources = [
      { file: "docs/x.md", text: `${POSITIVE_REGISTER} in prose.` },
      { file: "src/x.ts", text: `// ${POSITIVE_REGISTER} in a comment.\nthrow new Error("${POSITIVE_REGISTER} in code");` },
      { file: "src/unstructured-claims-baseline.ts", text: `// ${POSITIVE_REGISTER} but generated.` },
    ];
    const metrics = claimScopeMetrics(sources, []);

    expect(metrics.sourcesByScope).toEqual({ prose: 1, comments: 1, none: 1 });
    expect(metrics.excludedByCommentScope).toBe(1);
    expect(metrics.acceptedVerifiedLive).toBe(2);
    expect(metrics.accepted.map((row) => `${row.file}:${row.line}`)).toEqual(["docs/x.md:1", "src/x.ts:1"]);
  });

  it("excludes reason blocks and fences before measuring either accepted or comment-rejected rows", () => {
    const sources = [
      { file: "src/x.ts", text: `/*\nREASON: ${POSITIVE_REGISTER} in a recorded block.\nKIND: empirical\nPROVENANCE: MEASURED 2026-07-25\nFALSIFIER: false\n*/\nconst message = "${POSITIVE_REGISTER} in code";\n// ${POSITIVE_REGISTER} in a comment.` },
      { file: "docs/x.md", text: `\`\`\`\n${POSITIVE_REGISTER} inside a fence.\n\`\`\`\n${POSITIVE_REGISTER} outside the fence.` },
    ];
    const reasons = sources.flatMap(({ file, text }) => parseRecordedReasons(text, file));
    const metrics = claimScopeMetrics(sources, reasons);

    expect(reasons).toHaveLength(1);
    expect(metrics.excludedByCommentScope).toBe(1);
    expect(metrics.acceptedVerifiedLive).toBe(2);
    expect(metrics.accepted.map(({ file, line }) => `${file}:${line}`)).toEqual(["src/x.ts:8", "docs/x.md:4"]);
  });
});

describe("issueSources — a claim recorded outside the repo is still a claim (#1246)", () => {
  it("renders the body and each comment as its own addressable surface", () => {
    const sources = issueSources([{ number: 920, body: "b", comments: [{ body: "c1" }, { body: "c2" }] }]);
    expect(sources.map((s) => s.file)).toEqual(["issue #920", "issue #920 (comment 1)", "issue #920 (comment 2)"]);
  });
});

describe("the repo's own recorded reasons (the gate `pnpm verify` enforces)", () => {
  let reasons: ParsedReason[];
  beforeAll(() => { reasons = collectReasons(DEFAULT_ROOTS, REPO_ROOT); });

  // The exists predicate is real here on purpose: a TOUCHES: path that does not resolve makes the
  // subsystem-drift half permanently silent for that reason, which no structural check would see.
  it("are all well-formed, and every path they claim to watch resolves", () => {
    const bad = reasons
      .map((r) => ({ at: `${r.file}:${r.line}`, errors: validateRecordedReason(r, (p) => existsSync(resolve(REPO_ROOT, p))) }))
      .filter((x) => x.errors.length > 0);
    expect(bad).toEqual([]);
  });

  // A gate scoring an empty set passes forever and proves nothing — the same failure #345 recorded
  // as `requires-live-run: 0`. Both kinds must be present or the split is untested in the wild.
  it("include real reasons of both kinds, so this gate cannot pass vacuously", () => {
    expect(reasons.filter((r) => reasonKind(r) === "empirical").length).toBeGreaterThan(0);
    expect(reasons.filter((r) => reasonKind(r) === "decisional").length).toBeGreaterThan(0);
  });
});

describe("the claim ratchet (#1318/#1399) — the recorded set may shrink, never gain a member", () => {
  const claimsOf = (census: Record<string, string[]>) =>
    Object.entries(census).flatMap(([file, texts]) => texts.map((text, i) => ({ file, line: i + 1, text })));

  it("passes when every file's claims match its baseline exactly", () => {
    expect(claimDrift({ "a.md": ["x", "y", "z"], "b.md": ["q"] }, claimsOf({ "a.md": ["x", "y", "z"], "b.md": ["q"] }))).toEqual([]);
  });

  // The negative control. A per-file baseline is the point: a single global total is satisfied by
  // deleting a claim here and adding one there, leaving the population untouched. Since #1685 the
  // swap breaches on BOTH files — the gained one for its new line, the lost one for the row it left
  // behind — where before it named only the gain.
  it("fails on one added claim line, and on a swap that leaves the total unchanged", () => {
    expect(claimDrift({ "a.md": ["x"] }, claimsOf({ "a.md": ["x", "new"] })).map((d) => d.file)).toEqual(["a.md"]);
    const swap = claimDrift({ "a.md": ["x", "y"], "b.md": ["q"] }, claimsOf({ "a.md": ["x"], "b.md": ["q", "r"] }));
    expect(swap.map((d) => d.file).sort()).toEqual(["a.md", "b.md"]);
    expect(swap.find((d) => d.file === "b.md")?.added.map((c) => c.text)).toEqual(["r"]);
    expect(swap.find((d) => d.file === "a.md")?.dropped).toEqual(["y"]);
  });

  // #1399's fourth criterion, and the experiment its verifier ran and watched PASS. The count is
  // identical either side of this edit; only the text moved.
  it("fails on a REWORD that leaves the count untouched, and pairs the old text with the new", () => {
    const before = claimDrift({ "a.md": ["the pass cannot run with no live DB"] }, claimsOf({ "a.md": ["the pass cannot run with no live DB"] }));
    expect(before).toEqual([]);

    const after = claimDrift({ "a.md": ["the pass cannot run with no live DB"] }, claimsOf({ "a.md": ["the pass cannot run lacking a live DB"] }));
    expect(after).toHaveLength(1);
    expect(after[0]?.baseline).toBe(after[0]?.now);
    expect(after[0]?.added.map((c) => c.text)).toEqual(["the pass cannot run lacking a live DB"]);
    expect(after[0]?.dropped).toEqual(["the pass cannot run with no live DB"]);
  });

  // #1685 — retiring a claim is the direction the ratchet exists to ALLOW, but it has to be
  // performed: the baseline row goes with it. Left behind it fails nothing and tells nobody, while
  // the backlog number the gate prints keeps counting a claim that no longer exists. It must not
  // read as a reword either, which is what the empty `added` here pins.
  it("fails on a DEAD baseline row when a claim is deleted outright, and does not call it a reword", () => {
    const drift = claimDrift({ "a.md": ["x", "y"] }, claimsOf({ "a.md": ["x"] }));
    expect(drift.map((d) => d.file)).toEqual(["a.md"]);
    expect(drift[0]?.added).toEqual([]);
    expect(drift[0]?.dropped).toEqual(["y"]);
  });

  // The other direction of that pair, so the row above is not simply always-on: an untouched claim
  // produces neither half.
  it("stays green when the surviving claims still match, so the dead-row check is not always-on", () => {
    expect(claimDrift({ "a.md": ["x", "y"] }, claimsOf({ "a.md": ["x", "y"] }))).toEqual([]);
  });

  // A baseline file deleted outright is the same defect at file scale — every one of its rows is now
  // watching nothing, and before #1685 the file simply vanished from the gate's attention.
  it("fails when a whole baselined file is gone", () => {
    const drift = claimDrift({ "gone.md": ["x", "y"], "a.md": ["k"] }, claimsOf({ "a.md": ["k"] }));
    expect(drift.map((d) => d.file)).toEqual(["gone.md"]);
    expect(drift[0]?.dropped).toEqual(["x", "y"]);
  });

  it("gives a file absent from the baseline a budget of zero, so a new doc full of claims breaches", () => {
    expect(claimDrift({}, claimsOf({ "new.md": ["a", "b"] })).map((d) => d.added.length)).toEqual([2]);
  });

  // End-to-end over the real repo with a real claim-shaped line planted, rather than over a hand-
  // built census: proves the vocabulary, the census and the ratchet are actually wired to each other.
  // Filtered to the planted file, not scored against the whole list: scored globally this reddens for
  // any unrelated breach elsewhere in the repo, which is how it and the row below failed together in
  // run 30313783920 and named neither cause. A control has to isolate the rule it names.
  it("fires when a claim-shaped line is planted in the real SESSION.md venue", () => {
    const target = "SESSION.md";
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const planted = sources.map((s) => (s.file === target ? { ...s, text: `${s.text}\nThis cannot be measured by any existing tier.\n` } : s));
    const claims = untriagedClaims(planted, reasonsForCensus).filter((c) => !c.file.startsWith("issue #"));
    const row = claimDrift(CLAIM_BASELINE, claims).find((d) => d.file === target);
    expect(row?.added.map((c) => c.text)).toEqual(["This cannot be measured by any existing tier."]);
  });

  // #1347's fourth criterion, and the half the .md control above cannot speak to: the ratchet gated
  // prose only, so a claim planted in a source COMMENT moved nothing. Planted in a real `.ts` file
  // under the real vocabulary.
  it("fires when a claim-shaped comment is planted in a real .ts file", () => {
    const target = "src/alert-paths.ts";
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const planted = sources.map((s) => (s.file === target ? { ...s, text: `${s.text}\n// A planted claim: this cannot be measured by any existing tier.\n` } : s));
    const claims = untriagedClaims(planted, reasonsForCensus).filter((c) => !c.file.startsWith("issue #"));
    const row = claimDrift(CLAIM_BASELINE, claims).find((d) => d.file === target);
    expect(row?.added.map((c) => c.text)).toEqual(["// A planted claim: this cannot be measured by any existing tier."]);
  });

  // #1399's criterion 4 against the REAL repo and the REAL committed baseline: take a claim this
  // repo actually has on the baseline, reword it in place, and require the gate to go red. An
  // unchanged source file isolates this mutation while the generated baseline integration is pending.
  it("fires when a real baselined claim is reworded in place in a real repo file", () => {
    const target = "src/disclosure-venue.ts";
    const recorded = CLAIM_BASELINE[target] ?? [];
    expect(recorded.length, `${target} carries baselined claims to reword`).toBeGreaterThan(0);
    const original = recorded[0] as string;
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const planted = sources.map((s) => (s.file === target ? { ...s, text: s.text.replace(original, `${original} — reworded in place`) } : s));
    const claims = untriagedClaims(planted, reasonsForCensus).filter((c) => !c.file.startsWith("issue #"));
    const row = claimDrift(CLAIM_BASELINE, claims).find((d) => d.file === target);

    expect(row?.now, "the reword leaves the count identical").toBe(row?.baseline);
    expect(row?.added.map((c) => c.text)).toEqual([`${original} — reworded in place`]);
    expect(row?.dropped).toEqual([original]);
  });

  // #1685's criterion 3 against the REAL repo and the REAL committed baseline: delete a claim this
  // repo actually carries and require the gate to go red on the row it leaves behind. An unchanged
  // source file isolates this mutation from the intentionally pending generated-baseline integration.
  it("fires when a real baselined claim is deleted from a real repo file", () => {
    const target = "src/disclosure-venue.ts";
    const recorded = CLAIM_BASELINE[target] ?? [];
    expect(recorded.length, `${target} carries baselined claims to delete`).toBeGreaterThan(0);
    const original = recorded[0] as string;
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const planted = sources.map((s) => (s.file === target ? { ...s, text: s.text.replace(original, "// (claim removed)") } : s));
    const claims = untriagedClaims(planted, reasonsForCensus).filter((c) => !c.file.startsWith("issue #"));
    const row = claimDrift(CLAIM_BASELINE, claims).find((d) => d.file === target);

    expect(row?.added, "a deletion is not a reword — nothing replaced it").toEqual([]);
    expect(row?.dropped).toEqual([original]);
    expect(row?.now).toBe((row?.baseline ?? 0) - 1);
  });

  // The scale trap #1347 asks to decide first: code strings contain runtime messages and test titles,
  // while comments carry standing claims. Pinned by an example of each so a widening to whole-file
  // `.ts` cannot happen quietly; the current population is reported by the shipping CLI.
  it("reads a .ts comment but not a .ts code line, so ordinary code prose is not ratcheted", () => {
    const text = ['// this cannot be measured today', 'throw new Error("cannot seed: nothing to drop");'].join("\n");
    expect(untriagedClaims([{ file: "src/x.ts", text }], []).map((c) => c.line)).toEqual([1]);
    expect(untriagedClaims([{ file: "docs/x.md", text }], []).map((c) => c.line)).toEqual([1, 2]);
  });

  it("holds the committed baseline over this repo right now", () => {
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const claims = untriagedClaims(sources, reasonsForCensus).filter((c) => !c.file.startsWith("issue #"));
    // Since #1685 this is the standing measurement of the DEAD-row population too: any baseline row
    // with no live claim behind it comes back in `dropped` and reddens this line.
    // Summarised to strings (#1488): a Stryker in-place dry run prints a failed object as `{ …(5) }`,
    // which named neither the file nor the line and left that run's cause unrecoverable from its log.
    expect(claimDrift(CLAIM_BASELINE, claims).map((d) => `${d.file}: baseline ${d.baseline}, now ${d.now}, added ${JSON.stringify(d.added.map((c) => `${c.line}: ${c.text}`))}, dropped ${JSON.stringify(d.dropped)}`)).toEqual([]);
    // A baseline that drifted to zero would pass the line above forever while measuring nothing.
    expect(claimTotal(claimCounts(CLAIM_BASELINE))).toBeGreaterThan(100);
  });

  // #1401 — the breaching row says where it came from, because repo-wide scoring means it can sit in
  // a file this branch never opened. The three states are distinguishable or the output is a guess.
  describe("attributeClaim — a row this branch inherited is not a row it wrote", () => {
    const claim = { file: "src/x.ts", line: 12, text: "// this cannot be measured" };
    const blame = () => ({ sha: "aaa111", subject: "aaa111 an earlier commit" });

    it("marks a row blamed to a commit on this branch as AUTHORED here", () => {
      expect(attributeClaim(claim, blame, new Set(["aaa111"]))).toEqual({ known: true, sha: "aaa111", subject: "aaa111 an earlier commit", authoredHere: true });
    });

    it("marks a row blamed to a commit outside the branch range as INHERITED", () => {
      expect(attributeClaim(claim, blame, new Set(["bbb222"]))).toEqual({ known: true, sha: "aaa111", subject: "aaa111 an earlier commit", authoredHere: false });
    });

    // A shallow checkout blames every line to one grafted commit, so it would report EVERY row as
    // authored here — a confident wrong answer, which is worse than the stated absence.
    it("refuses to attribute anything when the branch range is unknowable, and says why", () => {
      const origin = attributeClaim(claim, blame, undefined);
      expect(origin.known).toBe(false);
      expect(origin.known === false && origin.why).toContain("shallow checkout");
    });

    it("says so when the line has no commit yet rather than inventing one", () => {
      const origin = attributeClaim(claim, () => undefined, new Set(["aaa111"]));
      expect(origin.known).toBe(false);
      expect(origin.known === false && origin.why).toContain("src/x.ts:12");
    });
  });

  // #1318's third criterion. A breach that reprints every claim in the file is the guessing game it
  // names: a reviewer needs the unmatched rows, not a changing whole-file population.
  describe("markNewClaims — the breach names the NEW lines, not every line in the file", () => {
    const at = (line: number, text: string) => ({ file: "d.md", line, text });

    it("marks only the line the baseline does not account for", () => {
      const marked = markNewClaims(["old one", "old two"], [at(1, "old one"), at(2, "old two"), at(3, "brand new")]);
      expect(marked.filter((m) => m.isNew).map((m) => m.claim.line)).toEqual([3]);
    });

    // A count baseline cannot do this: two identical claims and one recorded entry is still a breach,
    // and the second occurrence is the new one.
    it("matches as a multiset, so a claim written twice needs two baseline entries", () => {
      const marked = markNewClaims(["same claim"], [at(1, "same claim"), at(9, "same claim")]);
      expect(marked.map((m) => m.isNew)).toEqual([false, true]);
    });

    it("marks everything new for a file absent from the baseline — a new doc has a budget of zero", () => {
      expect(markNewClaims([], [at(1, "a"), at(2, "b")]).every((m) => m.isNew)).toBe(true);
    });

    // The guarantee the CLI leans on: whenever the count breaches, at least (now - baseline) lines
    // come back new, so a breach can never print an empty list and leave nothing to act on.
    it("never returns an empty set while the count is over budget", () => {
      const baseline = ["a", "b", "c"];
      const current = [at(1, "a"), at(2, "b"), at(3, "c"), at(4, "d")];
      expect(markNewClaims(baseline, current).filter((m) => m.isNew).length).toBeGreaterThanOrEqual(current.length - baseline.length);
    });
  });

  // The boundary itself, asserted rather than left implicit — #1347 existed precisely because it was
  // implicit, and a narrowing that forgets the disclosure would otherwise pass silently.
  it("reads prose whole, code as comments, and refuses to census the generated baseline (#1347)", () => {
    expect(censusScope("docs/design/x.md")).toBe("prose");
    expect(censusScope("briefs/fp-rules.txt")).toBe("prose");
    expect(censusScope("issue #1347")).toBe("prose");
    expect(censusScope("src/alert-paths.ts")).toBe("comments");
    expect(censusScope("src/scan/rules/semgrep/auth.yml")).toBe("comments");
    // Its rows quote every claim in the repo verbatim, so censusing it counts each claim twice.
    expect(censusScope("src/unstructured-claims-baseline.ts")).toBe("none");
  });

  // The #1311 sites were the population #1347's `.ts`-comment widening was BUILT to reach:
  // "untestable" was not in the vocabulary and `.ts` was not censused, so this test used to
  // assert the census found them as untriaged prose. #1311 re-tested each claim and found them still
  // true (not decayed, contrary to the issue's own premise — see the PR body),
  // and migrated them into REASON:/KIND:/PROVENANCE:/FALSIFIER: blocks rather than deleting them. So
  // the correct assertion flips: the widening still REACHES these files (proven generically by the
  // sibling `censusScope` test above), but those specific lines must no longer read as
  // untriaged, because they now carry a falsifier `--revalidate` re-tests instead of nobody.
  it("no longer flags #1311's three sites as untriaged — they are REASON blocks now, not bare prose (#1311)", () => {
    const sources = collectSources(DEFAULT_ROOTS, REPO_ROOT);
    const found = untriagedClaims(sources, reasonsForCensus).filter((c) => c.file === "src/audit-runners.ts" || c.file === "src/pentest/targets.ts");
    expect(found.filter((c) => /untestable in CI/.test(c.text))).toEqual([]);
  });
});
