import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readRecursiveSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { assertTableTiles, checkRuntimeVersions, NODE_LTS_CODENAMES, RUNTIME_TABLE, RUNTIME_TABLE_AS_OF } from "./runtime-version.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTarget(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-runtime-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  return dir;
}

const scan = (dir: string): Finding[] => checkRuntimeVersions(dir, readRecursiveSafe(dir));
const scanFiles = (files: Record<string, string>): Finding[] => scan(makeTarget(files));
// The verdict without the pin it is anchored to; the anchors are asserted on their own below (GitLab#3309).
const verdictId = (f: Finding): string => f.id.split("#")[0]!;
const ids = (findings: Finding[]): string[] => findings.map(verdictId).sort();
const byId = (findings: Finding[], id: string): Finding | undefined => findings.find((f) => verdictId(f) === id);
const FIXTURES = "targets/calibration/fixtures";

// The table's staleness gate (#1498) is deliberately NOT here. A date assertion in the light suite
// failed every merge request once the table aged, related or not; per the operator's ruling on
// GitLab #1503 (option (c)) it lives in src/scan/runtime-feeds.ts and runs in the daily
// schedule:freshness job and in light:runtime-freshness, which only merge requests touching the table
// or its check start. Its window logic is tested with a fixed clock in src/scan/runtime-feeds.test.ts.

// GitLab #1498 acceptance fixtures, committed under targets/calibration so the root dry-run carries
// them through the whole pipeline. Each test also runs the check on the fixture ROOT alone.
describe("committed runtime fixtures (#1498)", () => {
  it("a PHP target pinned to a vulnerable version names the pin, the file, and both CVEs", () => {
    const findings = scan(`${FIXTURES}/b28-php-vulnerable-pin`);
    expect(ids(findings)).toEqual(["RUNTIME-PHP-CVE"]);
    const row = findings[0]!;
    expect(row.location).toBe(".php-version");
    expect(row.evidence).toContain(".php-version pins PHP 8.4.20 (PHP 8.4 line, fixed in 8.4.29)");
    for (const id of ["CVE-2026-109618", "CVE-2026-109619"]) expect(row.evidence).toContain(id);
    expect(row.evidence).toContain("https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w");
    expect(row.evidence).toContain(`dated ${RUNTIME_TABLE_AS_OF}`);
    expect(row.evidence).toContain("says nothing about the interpreter actually running in production");
    expect(row).toMatchObject({ severity: "Critical", precisionTier: "high", taxonomy: "Known-vulnerable runtime interpreter", category: "Dependency CVE" });
  });

  it("a PHP target pinned to the fixed release draws nothing", () => {
    expect(scan(`${FIXTURES}/b28-php-patched-pin`)).toEqual([]);
  });

  it("a Node.js target on an end-of-life line draws the EOL row, naming the pin and its file", () => {
    const findings = scan(`${FIXTURES}/b28-node-eol-pin`);
    expect(ids(findings)).toEqual(["RUNTIME-NODE-EOL"]);
    expect(findings[0]!.evidence).toContain(".nvmrc pins Node.js 20.11.1 (Node.js 21 and older (18.x support ended 2025-04-30, 20.x on 2026-04-30))");
    expect(findings[0]).toMatchObject({ severity: "High", precisionTier: "high", taxonomy: "EOL runtime interpreter" });
  });

  it("a target with no runtime pin gets the explicit not-assessed row, never silence", () => {
    const findings = scan(`${FIXTURES}/b28-runtime-no-pin`);
    expect(ids(findings)).toEqual(["RUNTIME-VERSION-00"]);
    expect(findings[0]!.title).toBe("Runtime interpreter version not pinned in the repo — not checked against runtime CVEs");
    expect(findings[0]!.evidence).toContain("No PHP or Node.js runtime pin was found in the repository");
    expect(findings[0]).toMatchObject({ severity: "Info", confidence: "N/A", taxonomy: "Coverage — runtime interpreter version not assessed" });
  });

  it("a moving alias is disclosed as found-but-unassessed, not treated as no pin", () => {
    const findings = scan(`${FIXTURES}/b28-runtime-unresolved-pin`);
    expect(ids(findings)).toEqual(["RUNTIME-VERSION-00"]);
    expect(findings[0]!.title).toBe("Runtime interpreter version not assessed for some pins");
    expect(findings[0]!.evidence).toContain("1 runtime pin was found but could not be evaluated: .nvmrc — `lts/*` is not a version or constraint Harvey can evaluate");
    expect(findings[0]!.evidence).not.toContain("No PHP or Node.js runtime pin was found");
  });
});

// Every table boundary, probed through an exact pin. Deleting or shifting a row flips one of these.
describe("table boundaries, exact pins (#1498)", () => {
  const verdict = (file: string, version: string): string => {
    const findings = scanFiles({ [file]: `${version}\n` });
    return ids(findings).join(",") || "none";
  };

  it.each([
    ["8.1.99", "RUNTIME-PHP-EOL"], ["7.4.33", "RUNTIME-PHP-EOL"],
    ["8.2.0", "RUNTIME-PHP-CVE"], ["8.2.34", "RUNTIME-PHP-CVE"], ["8.2.35", "RUNTIME-PHP-CVE"], ["8.2.36", "RUNTIME-PHP-CVE"], ["8.2.37", "none"],
    ["8.3.35", "RUNTIME-PHP-CVE"], ["8.3.36", "RUNTIME-PHP-CVE"], ["8.3.37", "RUNTIME-PHP-CVE"], ["8.3.38", "none"],
    ["8.4.26", "RUNTIME-PHP-CVE"], ["8.4.27", "RUNTIME-PHP-CVE"], ["8.4.28", "RUNTIME-PHP-CVE"], ["8.4.29", "none"],
    ["8.5.11", "RUNTIME-PHP-CVE"], ["8.5.12", "RUNTIME-PHP-CVE"], ["8.5.13", "RUNTIME-PHP-CVE"], ["8.5.14", "none"],
    // 8.6 launched 2026-11-19 with no security release (GitLab #2032); its first one, 8.6.1 of 2026-12-17, is now the fix.
    ["8.6.0", "RUNTIME-PHP-CVE"], ["8.6.1", "none"], ["8.6.3", "none"],
    ["8.7.0", "RUNTIME-VERSION-00"],
  ])("PHP %s → %s", (version, expected) => {
    expect(verdict(".php-version", version)).toBe(expected);
  });

  it.each([
    ["18.20.8", "RUNTIME-NODE-EOL"], ["20.20.2", "RUNTIME-NODE-EOL"], ["21.7.3", "RUNTIME-NODE-EOL"],
    ["22.23.3", "RUNTIME-NODE-CVE"], ["22.23.4", "RUNTIME-NODE-CVE"], ["22.23.5", "RUNTIME-NODE-CVE"], ["22.24.0", "none"],
    ["23.11.1", "RUNTIME-NODE-EOL"],
    ["24.22.0", "RUNTIME-NODE-CVE"], ["24.22.1", "RUNTIME-NODE-CVE"], ["24.22.2", "RUNTIME-NODE-CVE"], ["24.22.3", "RUNTIME-NODE-CVE"], ["24.23.0", "RUNTIME-NODE-CVE"], ["24.24.0", "none"],
    ["25.9.0", "RUNTIME-NODE-EOL"],
    ["26.12.0", "RUNTIME-NODE-CVE"], ["v26.12.1", "RUNTIME-NODE-CVE"], ["26.13.0", "RUNTIME-NODE-CVE"], ["v26.13.1", "RUNTIME-NODE-CVE"], ["26.14.0", "RUNTIME-NODE-CVE"], ["v26.15.0", "none"],
    ["27.0.0", "RUNTIME-VERSION-00"],
  ])("Node.js %s → %s", (version, expected) => {
    expect(verdict(".node-version", version)).toBe(expected);
  });

  it("cites only the Node.js CVEs that affect the pinned line", () => {
    const on22 = byId(scanFiles({ ".nvmrc": "22.1.0\n" }), "RUNTIME-NODE-CVE")!.evidence;
    const on26 = byId(scanFiles({ ".nvmrc": "26.1.0\n" }), "RUNTIME-NODE-CVE")!.evidence;
    expect(on22).toContain("CVE-2026-111497");
    expect(on22).not.toContain("CVE-2026-105483"); // the blog: affects 26.x and 24.x only
    expect(on22).not.toContain("CVE-2026-106070"); // 26.x only
    expect(on26).toContain("CVE-2026-105483");
    expect(on26).toContain("CVE-2026-106070");
    expect(on26).toContain("https://nodejs.org/en/blog/vulnerability/october-2026-security-releases");
    expect(on26).toContain("https://nodejs.org/en/blog/vulnerability/november-2026-security-releases");
    expect(on26).toContain("https://nodejs.org/en/blog/vulnerability/december-2026-security-releases");
  });

  // The December post (nodejs.org, read 2026-12-12) lists CVE-2026-143946 for 26.x only and CVE-2026-143936 and
  // CVE-2026-143949 for 26.x and 24.x, so a pin on the November release is told of them only on those lines.
  it("cites only the December CVEs that affect the pinned line (a pin on the November release hears only December)", () => {
    const nov = (version: string) => byId(scanFiles({ ".nvmrc": `${version}\n` }), "RUNTIME-NODE-CVE")!.evidence;
    const on22 = nov("22.23.5");
    expect(on22).toContain("CVE-2026-143941");
    expect(on22).not.toContain("CVE-2026-143946");
    expect(on22).not.toContain("CVE-2026-143949");
    expect(on22).not.toContain("CVE-2026-123864"); // November, fixed by 22.23.5
    expect(on22).toContain("fixed in 22.24.0");
    const on24 = nov("24.22.3");
    expect(on24).toContain("CVE-2026-143949");
    expect(on24).not.toContain("CVE-2026-143946");
    const on26 = nov("26.13.1");
    expect(on26).toContain("CVE-2026-143946");
    expect(on26).toContain("CVE-2026-143949");
    expect(on26).not.toContain("CVE-2026-123863"); // November, fixed by 26.13.1
  });

  // GitLab #1944: with a newer fix on every line, a pin on the October release is below the fix but must be
  // told only about what the November release fixed, never that the October CVEs are still open.
  it("cites only the advisories a pin is below the fix of (a pin on the October release hears only the November CVEs)", () => {
    const oct = (version: string) => byId(scanFiles({ ".nvmrc": `${version}\n` }), "RUNTIME-NODE-CVE")!.evidence;
    const on22 = oct("22.23.4");
    expect(on22).toContain("CVE-2026-123864"); // November, affects 22.x
    expect(on22).toContain("CVE-2026-106071"); // listed again in November for 22.x and 24.x
    expect(on22).not.toContain("CVE-2026-111497"); // October, fixed by 22.23.4
    expect(on22).not.toContain("CVE-2026-123863"); // November, affects 24.x and 26.x only
    expect(on22).not.toContain("october-2026-security-releases");
    expect(on22).toContain("fixed in 22.24.0");
    const on26 = oct("26.12.1");
    expect(on26).toContain("CVE-2026-123863");
    expect(on26).not.toContain("CVE-2026-106071"); // 26.x was fixed in October; November only extended it to 22.x and 24.x
    expect(on26).not.toContain("CVE-2026-111497");
    const below = oct("22.23.3");
    expect(below).toContain("CVE-2026-111497");
    expect(below).toContain("CVE-2026-123864");
  });

  // The PHP CVE records (cveawg.mitre.org, read 2026-11-19) state which lines each November CVE affects.
  it("cites only the PHP CVEs that affect the pinned line, and a pin on the October release hears only the November ones", () => {
    const evidence = (version: string) => byId(scanFiles({ ".php-version": `${version}\n` }), "RUNTIME-PHP-CVE")!.evidence;
    const on82 = evidence("8.2.35");
    expect(on82).toContain("CVE-2026-129496"); // November, all four lines
    expect(on82).not.toContain("CVE-2026-109618"); // October, fixed by 8.2.35
    expect(on82).not.toContain("CVE-2026-129474"); // 8.5 only
    expect(on82).not.toContain("CVE-2026-129481"); // 8.3 to 8.5
    expect(on82).not.toContain("CVE-2026-129501"); // 8.4 and 8.5
    expect(on82).not.toContain("CVE-2026-129182"); // 8.5 only
    expect(on82).toContain("fixed in 8.2.37");
    const on83 = evidence("8.3.36");
    expect(on83).toContain("CVE-2026-129481");
    expect(on83).not.toContain("CVE-2026-129501");
    expect(on83).not.toContain("CVE-2026-129182");
    const on84 = evidence("8.4.27");
    expect(on84).toContain("CVE-2026-129501");
    expect(on84).not.toContain("CVE-2026-129438"); // 8.5 only
    expect(on84).not.toContain("CVE-2026-129182");
    const on85 = evidence("8.5.12");
    for (const id of ["CVE-2026-129474", "CVE-2026-129182", "CVE-2026-129438", "CVE-2026-129501", "CVE-2026-129481"]) expect(on85).toContain(id);
    expect(on85).not.toContain("CVE-2026-109619");
    const below = evidence("8.5.11");
    expect(below).toContain("CVE-2026-109618");
    expect(below).toContain("CVE-2026-129474");
  });

  // The December releases (php.net/ChangeLog-8.php, counted per section 2026-12-20) list fifteen CVE ids in each of the
  // five sections, each record affecting every release of its line below the fix, so a pin on the November release
  // hears exactly these and no other.
  const DECEMBER_IDS = [
    "CVE-2026-151070", "CVE-2026-151113", "CVE-2026-150630", "CVE-2026-128988", "CVE-2026-150691", "CVE-2024-8928",
    "CVE-2026-150185", "CVE-2026-150739", "CVE-2026-151055", "CVE-2026-151056", "CVE-2026-151083", "CVE-2026-151112",
    "CVE-2026-150690", "CVE-2026-150728", "CVE-2026-150387",
  ];
  it("a pin on the November release hears exactly the fifteen December CVEs, on every line including 8.6", () => {
    const cited = (version: string): string[] => [...new Set(byId(scanFiles({ ".php-version": `${version}\n` }), "RUNTIME-PHP-CVE")!.evidence.match(/CVE-\d{4}-\d+/g) ?? [])].sort();
    const fixes: Record<string, string> = { "8.2.36": "8.2.37", "8.3.37": "8.3.38", "8.4.28": "8.4.29", "8.5.13": "8.5.14", "8.6.0": "8.6.1" };
    expect(DECEMBER_IDS).toHaveLength(15);
    for (const [pin, fix] of Object.entries(fixes)) {
      expect(byId(scanFiles({ ".php-version": `${pin}\n` }), "RUNTIME-PHP-CVE")!.evidence).toContain(`fixed in ${fix}`);
      expect(cited(pin)).toEqual([...DECEMBER_IDS].sort());
    }
    expect(cited("8.6.0")).not.toContain("CVE-2026-109618"); // October, and 8.6 launched after it
    expect(cited("8.5.12")).toContain("CVE-2026-129496"); // an older pin still hears November too
  });
});

// GitLab #2165: CVE-2026-48841 is a uriparser record that names no PHP release; php-src's NEWS names it in 8.5.13,
// and only 8.5 and later bundle uriparser (read 2026-12-28).
describe("the bundled-uriparser advisory (GitLab #2165)", () => {
  const ID = "CVE-2026-48841";
  const rows = (version: string): Finding[] => scanFiles({ ".php-version": `${version}\n` });

  it.each(["8.5.0", "8.5.12"])("an exact pin on %s is told of it, rated as the library's", (version) => {
    const evidence = byId(rows(version), "RUNTIME-PHP-CVE")!.evidence;
    expect(evidence).toContain(`${ID} (medium, CVSS v3.1 4.8, rated for the bundled uriparser library)`);
    expect(evidence).toContain("https://github.com/php/php-src/blob/php-8.5.13/NEWS");
  });

  it.each(["8.2.35", "8.4.27", "8.5.13", "8.6.0"])("an exact pin on %s is not told of it", (version) => {
    expect(byId(rows(version), "RUNTIME-PHP-CVE")!.evidence).not.toContain(ID);
  });

  it("the end-of-life row does not count it among PHP's own CVE records", () => {
    const eol = byId(rows("8.1.0"), "RUNTIME-PHP-EOL")!;
    expect(eol.evidence).toContain("PHP's own CVE records for CVE-2026-109618");
    expect(eol.evidence).not.toContain(ID);
    expect(eol.references).not.toContain("https://github.com/php/php-src/blob/php-8.5.13/NEWS");
  });
});

// GitLab #2033: a CVE record can open its affected range mid-line, so a pin below the start is not affected.
// CVE-2026-127960 starts at 8.2.28, 8.3.18 and 8.4.5 and CVE-2026-129291 at 8.2.7 (cveawg.mitre.org, read 2026-11-23).
describe("advisories that start mid-line (GitLab #2033)", () => {
  const told = (file: string, spec: string): string => byId(scanFiles({ [file]: spec }), "RUNTIME-PHP-CVE")?.evidence ?? "";
  const CVE_A = "CVE-2026-127960";
  const CVE_B = "CVE-2026-129291";

  it.each([
    ["8.2.5", false, false], ["8.2.6", false, false], ["8.2.7", false, true], ["8.2.27", false, true], ["8.2.28", true, true],
    ["8.3.17", false, true], ["8.3.18", true, true], ["8.4.4", false, true], ["8.4.5", true, true], ["8.5.0", true, true],
  ])("an exact pin on %s is told of 127960=%s and 129291=%s", (version, a, b) => {
    const evidence = told(".php-version", `${version}\n`);
    expect(evidence).toContain("CVE-2026-129496"); // every pin here is still below its line's fix and told of the rest
    expect(evidence.includes(CVE_A)).toBe(a);
    expect(evidence.includes(CVE_B)).toBe(b);
  });

  it("the calibration pin 8.4.20 is above every start, so its evidence still names both", () => {
    const evidence = byId(scan(`${FIXTURES}/b28-php-vulnerable-pin`), "RUNTIME-PHP-CVE")!.evidence;
    expect(evidence).toContain(CVE_A);
    expect(evidence).toContain(CVE_B);
  });

  it("a range is judged by what it admits: ^8.2 and ~8.2.5 reach 8.2.28, a range ending below the start does not", () => {
    const composer = (spec: string): string => told("composer.json", JSON.stringify({ require: { php: spec } }));
    expect(composer("^8.2")).toContain(CVE_A);
    expect(composer("~8.2.5")).toContain(CVE_A);
    const narrow = composer(">=8.2.5 <8.2.10");
    expect(narrow).toContain(CVE_B); // 8.2.7 is inside the range
    expect(narrow).not.toContain(CVE_A); // 8.2.28 is not
  });

  it("records each start in the table, and the table check refuses a start that is not inside its line or below its fix", () => {
    const rows = Object.fromEntries(RUNTIME_TABLE.php.advisories.filter((a) => a.introducedIn).map((a) => [a.id, a.introducedIn]));
    expect(rows).toEqual({ [CVE_A]: { "8.2": "8.2.28", "8.3": "8.3.18", "8.4": "8.4.5" }, [CVE_B]: { "8.2": "8.2.7" } });
    const withStart = (introducedIn: Record<string, string>) => ({ ...RUNTIME_TABLE.php, advisories: RUNTIME_TABLE.php.advisories.map((a) => (a.id === CVE_A ? { ...a, introducedIn } : a)) });
    expect(() => assertTableTiles("php", withStart({ "8.2": "8.2.28" }))).not.toThrow();
    expect(() => assertTableTiles("php", withStart({ "8.2": "8.3.1" }))).toThrow(/start 8\.3\.1 is outside 8\.2/);
    expect(() => assertTableTiles("php", withStart({ "8.2": "8.2.36" }))).toThrow(/not below its fix 8\.2\.36/);
  });
});

// GitLab #1955: CVE-2026-106071 is fixed on 26.x by 26.12.1 (the fixing commit is in that release; see the table comment).
describe("CVE-2026-106071 on the Node.js 26 line (GitLab #1955)", () => {
  const told = (version: string): string => byId(scanFiles({ ".node-version": `${version}\n` }), "RUNTIME-NODE-CVE")!.evidence;
  it("a 26.12.0 pin is told of it and a 26.12.1 pin is not", () => {
    expect(told("26.12.0")).toContain("CVE-2026-106071");
    expect(told("26.12.1")).not.toContain("CVE-2026-106071");
  });
  it("the table row names 26.12.1 for 26.x and the November releases for 22.x and 24.x", () => {
    expect(RUNTIME_TABLE.node.advisories.find((a) => a.id === "CVE-2026-106071")!.fixedIn).toEqual({ "22": "22.23.5", "24": "24.22.3", "26": "26.12.1" });
  });
});

// GitLab #2037: the impact sentence prints on every finding of a runtime, so a count in it that is true of the
// releases together is false of the CVEs listed for one pin. It states no count at all, and this holds it to that.
describe("impact text states no count the evidence list could contradict (GitLab #2037)", () => {
  const COUNT = /\b(\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty)\b/i;
  const prose = (impact: string): string => impact.replace(/CVE-\d{4}-\d+|CVSS v4 \d+\.\d+|HTTP\/2|TLS 1\.2|\d{4}(-\d{2}-\d{2})?|PHP2Shell/g, "");
  it.each([
    [".php-version", "8.2.35", "RUNTIME-PHP-CVE"], [".php-version", "8.3.36", "RUNTIME-PHP-CVE"], [".php-version", "8.4.27", "RUNTIME-PHP-CVE"], [".php-version", "8.5.12", "RUNTIME-PHP-CVE"], [".php-version", "8.6.0", "RUNTIME-PHP-CVE"],
    [".node-version", "22.23.4", "RUNTIME-NODE-CVE"], [".node-version", "24.22.1", "RUNTIME-NODE-CVE"], [".node-version", "26.12.1", "RUNTIME-NODE-CVE"],
  ])("%s %s: impact carries no number, and the evidence still lists its own CVEs", (file, version, id) => {
    const finding = byId(scanFiles({ [file]: `${version}\n` }), id)!;
    expect(finding.evidence.match(/CVE-\d{4}-\d+/g)?.length).toBeGreaterThan(0);
    expect(prose(finding.impact)).not.toMatch(COUNT);
  });

  it("the guard fires on a count: the pre-fix sentence is caught", () => {
    expect(prose("The 2026-11-19 releases fix seventeen more in the interpreter, seven rated critical")).toMatch(COUNT);
  });
});

describe("runtime table tiling when a line has no advisory yet (GitLab #2032)", () => {
  const php = RUNTIME_TABLE.php;
  // The table as it stood before 8.6.1: the 8.6 line named by no advisory, so it carries its first release.
  const before86Fix = {
    ...php,
    supported: php.supported.map((l) => (l.line === "8.6" ? { ...l, fixed: "8.6.0" } : l)),
    advisories: php.advisories.map((a) => ({ ...a, lines: a.lines.filter((line) => line !== "8.6") })).filter((a) => a.lines.length > 0),
  };
  it("the shipped tables pass, and PHP 8.6 carries the 8.6.1 fix its December advisories name", () => {
    expect(() => assertTableTiles("php", php)).not.toThrow();
    expect(() => assertTableTiles("node", RUNTIME_TABLE.node)).not.toThrow();
    expect(php.supported.find((l) => l.line === "8.6")).toMatchObject({ floor: "8.6.0", fixed: "8.6.1", supportEnds: "2030-12-31" });
    expect(php.ceiling).toBe("8.7.0");
  });

  it("a line with no advisory may carry only its first release as fixed", () => {
    expect(() => assertTableTiles("php", before86Fix)).not.toThrow();
    const withFix = (fixed: string) => ({ ...before86Fix, supported: before86Fix.supported.map((l) => (l.line === "8.6" ? { ...l, fixed } : l)) });
    expect(() => assertTableTiles("php", withFix("8.6.1"))).toThrow(/8\.6 fix 8\.6\.1 is not the newest fix its advisories name \(none\)/);
  });

  it("a line whose advisories name a newer fix still throws, and a first-release fix does not pass for it", () => {
    const withFix = (fixed: string) => ({ ...php, supported: php.supported.map((l) => (l.line === "8.5" ? { ...l, fixed } : l)) });
    expect(() => assertTableTiles("php", withFix("8.5.13"))).toThrow(/8\.5 fix 8\.5\.13 is not the newest fix its advisories name \(8\.5\.14\)/);
    expect(() => assertTableTiles("php", withFix("8.5.0"))).toThrow(/not the newest fix/);
  });

  it("an advisory that names a fix on 8.6 makes 8.6.1 stale", () => {
    const advisory = { id: "CVE-TEST", severity: "high", url: "https://example.test", lines: ["8.6"], fixedIn: { "8.6": "8.6.2" } };
    expect(() => assertTableTiles("php", { ...php, advisories: [...php.advisories, advisory] })).toThrow(/8\.6 fix 8\.6\.1 is not the newest fix its advisories name \(8\.6\.2\)/);
  });
});

describe("pin sources and range honesty (#1498)", () => {
  it("composer.json: an exact platform pin is high-tier 'pins'; a range is review-tier 'allows'", () => {
    const findings = scanFiles({ "composer.json": JSON.stringify({ require: { php: "^8.1" }, config: { platform: { php: "8.3.35" } } }) });
    const exact = findings.filter((f) => f.location === "composer.json (config.platform.php)");
    expect(ids(exact)).toEqual(["RUNTIME-PHP-CVE"]);
    expect(exact[0]!.precisionTier).toBe("high");
    expect(exact[0]!.evidence).toContain("composer.json (config.platform.php) pins PHP 8.3.35");
    const range = findings.filter((f) => f.location === "composer.json (require.php)");
    expect(ids(range)).toEqual(["RUNTIME-PHP-CVE", "RUNTIME-PHP-EOL"]);
    for (const row of range) {
      expect(row.precisionTier).toBe("review");
      expect(row.evidence).toContain("composer.json (require.php) declares `^8.1`, which allows");
      expect(row.evidence).not.toMatch(/\bpins\b|\bruns\b/);
      expect(row.evidence).toContain("not which version is deployed");
    }
    expect(byId(range, "RUNTIME-PHP-EOL")!.evidence).toContain("PHP 8.1.0 (PHP 8.1 and older)");
  });

  it.each([
    [">=8.2.37", "none"],
    [">=8.2.36", "RUNTIME-PHP-CVE"],
    ["~8.4.29", "none"],
    ["~8.4.28", "RUNTIME-PHP-CVE"],
    ["~8.4", "RUNTIME-PHP-CVE"], // Composer tilde: >=8.4 <9.0, so 8.5.0 is admitted
    ["^8.2.37", "RUNTIME-PHP-CVE"], // bounded: names 8.3–8.6, whose first releases are unpatched
    ["^7.4|^8.0", "RUNTIME-PHP-CVE,RUNTIME-PHP-EOL"],
    [">=8.5.14 <8.6", "none"],
    [">=8.5.13 <8.6", "RUNTIME-PHP-CVE"],
    ["8.4.*", "RUNTIME-PHP-CVE"],
    ["dev-master", "RUNTIME-VERSION-00"],
    ["!=8.0.0", "RUNTIME-VERSION-00"],
  ])("composer require.php %s → %s", (spec, expected) => {
    expect(ids(scanFiles({ "composer.json": JSON.stringify({ require: { php: spec } }) })).join(",") || "none").toBe(expected);
  });

  it.each([
    [">=18", "RUNTIME-NODE-EOL"],
    [">=22.23.4", "RUNTIME-NODE-CVE"], // unbounded: judged on its floor only
    [">=22.23.5", "RUNTIME-NODE-CVE"],
    [">=22.24.0", "none"],
    ["^24.24.0", "none"],
    ["^24.22.3", "RUNTIME-NODE-CVE"],
    ["^24.22.1", "RUNTIME-NODE-CVE"],
    ["^22", "RUNTIME-NODE-CVE"],
    ["20.x", "RUNTIME-NODE-EOL"],
    [">=22 <26", "RUNTIME-NODE-CVE,RUNTIME-NODE-EOL"], // admits 23.x and 25.x
    ["18 || 20", "RUNTIME-NODE-EOL"],
    ["22.24.0 - 22.30.0", "none"],
    ["*", "RUNTIME-NODE-EOL"],
    ["latest", "RUNTIME-VERSION-00"],
  ])("package.json engines.node %s → %s", (spec, expected) => {
    expect(ids(scanFiles({ "package.json": JSON.stringify({ engines: { node: spec } }) })).join(",") || "none").toBe(expected);
  });

  it("an engines-less package.json is not a pin", () => {
    expect(ids(scanFiles({ "package.json": JSON.stringify({ name: "x", dependencies: { next: "16.4.1" } }) }))).toEqual(["RUNTIME-VERSION-00"]);
  });

  it(".nvmrc LTS codenames resolve to their line; lts/* stays unassessed", () => {
    const iron = scanFiles({ ".nvmrc": "lts/iron\n" });
    expect(ids(iron)).toEqual(["RUNTIME-NODE-EOL"]);
    expect(iron[0]!.location).toBe(".nvmrc (lts/iron)");
    expect(iron[0]!.precisionTier).toBe("review");
    expect(ids(scanFiles({ ".nvmrc": "lts/*\n" }))).toEqual(["RUNTIME-VERSION-00"]);
  });

  it(".nvmrc lts/lithium resolves to line 26 (codename from nodejs/Release schedule.json v26, read 2026-11-05)", () => {
    expect(NODE_LTS_CODENAMES.lithium).toBe("26");
    const lithium = scanFiles({ ".nvmrc": "lts/Lithium\n" });
    expect(ids(lithium)).toEqual(["RUNTIME-NODE-CVE"]);
    expect(lithium[0]!.location).toBe(".nvmrc (lts/Lithium)");
  });

  it(".tool-versions: php and nodejs lines are pins; other runtimes are disclosed as not covered", () => {
    const findings = scanFiles({ ".tool-versions": "php 8.5.11\nnodejs 24.24.0\npython 3.12.1\npnpm 9.0.0\n" });
    expect(ids(findings)).toEqual(["RUNTIME-PHP-CVE", "RUNTIME-VERSION-00"]);
    expect(byId(findings, "RUNTIME-PHP-CVE")!.location).toBe(".tool-versions (line 1: php)");
    const row = byId(findings, "RUNTIME-VERSION-00")!;
    expect(row.evidence).toContain(".tool-versions line 3 (Python 3.12.1)");
    expect(row.evidence).not.toContain("pnpm");
    expect(row.evidence).not.toContain("No PHP or Node.js runtime pin was found");
  });

  it("Dockerfile: official php/node images are pins, floating tags 'allow', unresolved tags are disclosed", () => {
    const findings = scanFiles({
      "Dockerfile": "FROM --platform=$BUILDPLATFORM node:22.11.0-alpine AS build\nFROM php:8.3-fpm\nFROM node:${NODE_VERSION}\nFROM ubuntu:22.04\n",
      "docker/web.dockerfile": "FROM docker.io/library/node:26.15.0@sha256:abc123\n",
    });
    const node = findings.find((f) => f.location === "Dockerfile (line 1: FROM node:22.11.0-alpine)")!;
    expect(node).toMatchObject({ id: "RUNTIME-NODE-CVE#Dockerfile:1", precisionTier: "high" });
    const php = findings.find((f) => f.location === "Dockerfile (line 2: FROM php:8.3-fpm)")!;
    expect(php).toMatchObject({ id: "RUNTIME-PHP-CVE#Dockerfile:2", precisionTier: "review" });
    expect(php.evidence).toContain("declares `8.3`, which allows PHP 8.3.0");
    expect(byId(findings, "RUNTIME-VERSION-00")!.evidence).toContain("Dockerfile (line 3: FROM node:${NODE_VERSION}) — the image tag `${NODE_VERSION}` names no version");
    expect(findings.some((f) => f.location.includes("ubuntu") || f.location.includes("web.dockerfile"))).toBe(false);
  });

  // GitLab #1505 acceptance 1: a build-argument default declared before FROM is the declared pin.
  it("Dockerfile: ARG NODE_VERSION=20 + FROM node:${NODE_VERSION} draws the EOL row naming the Dockerfile", () => {
    const findings = scanFiles({ "Dockerfile": "ARG NODE_VERSION=20\nFROM node:${NODE_VERSION}\n" });
    expect(ids(findings)).toEqual(["RUNTIME-NODE-EOL"]);
    expect(findings[0]!.location).toBe("Dockerfile (line 2: FROM node:${NODE_VERSION} (build-argument default: node:20))");
    expect(findings[0]!.evidence).toContain("Node.js");
  });

  it.each([
    ["ARG NODE_VERSION=20\nFROM node:$NODE_VERSION-alpine\n", "RUNTIME-NODE-EOL"],
    ['ARG V="20" EXTRA=1\nFROM node:${V}\n', "RUNTIME-NODE-EOL"],
    ["FROM node:${NODE_VERSION:-20}\n", "RUNTIME-NODE-EOL"],
    ["ARG NODE_VERSION=20\nARG NODE_VERSION=26.15.0\nFROM node:${NODE_VERSION}\n", "none"],
    ["ARG NODE_VERSION\nFROM node:${NODE_VERSION}\n", "RUNTIME-VERSION-00"],
    // Docker scopes an ARG declared before the first FROM to every FROM line; one declared after is not visible to them.
    ["ARG NODE_VERSION=20\nFROM alpine\nFROM node:${NODE_VERSION}\n", "RUNTIME-NODE-EOL"],
    ["FROM alpine\nARG NODE_VERSION=20\nFROM node:${NODE_VERSION}\n", "RUNTIME-VERSION-00"],
    ["ARG NODE_VERSION=20\nARG NODE_VERSION\nFROM node:${NODE_VERSION}\n", "RUNTIME-VERSION-00"],
  ])("Dockerfile ARG resolution: %j -> %s", (dockerfile, expected) => {
    expect(ids(scanFiles({ Dockerfile: dockerfile })).join(",") || "none").toBe(expected);
  });

  // GitLab#3309: two pins that earn the same verdict are two findings, each under its own id.
  it("a two-stage Dockerfile on one end-of-life base mints one id per FROM line", () => {
    const findings = scanFiles({ Dockerfile: "FROM node:20-alpine AS build\nRUN true\nFROM node:20-alpine\n" });
    expect(findings.map((f) => f.id)).toEqual(["RUNTIME-NODE-EOL#Dockerfile:1", "RUNTIME-NODE-EOL#Dockerfile:3"]);
  });

  it("every other place a pin can repeat a verdict has its own id too", () => {
    const findings = scanFiles({
      ".nvmrc": "20.11.1\n",
      "package.json": JSON.stringify({ engines: { node: "20.x" } }),
      "composer.json": JSON.stringify({ require: { php: "8.1.0" }, config: { platform: { php: "8.1.0" } } }),
    });
    expect(findings.map((f) => f.id).sort()).toEqual([
      "RUNTIME-NODE-EOL#.nvmrc",
      "RUNTIME-NODE-EOL#package.json:engines.node",
      "RUNTIME-PHP-EOL#composer.json:config.platform.php",
      "RUNTIME-PHP-EOL#composer.json:require.php",
    ]);
  });

  it("ignores pins inside dependency and build trees", () => {
    expect(ids(scanFiles({ "node_modules/old/package.json": JSON.stringify({ engines: { node: ">=0.10" } }), "vendor/x/composer.json": JSON.stringify({ require: { php: ">=5.3" } }) }))).toEqual(["RUNTIME-VERSION-00"]);
  });
});

describe("runtime-interpreter-version registry producer (#1498)", () => {
  const run = (dir: string) => {
    const context = new MechanicalScanContext(dir);
    try {
      return runRegisteredConfigurationDetectors({ context });
    } finally {
      context.dispose();
    }
  };

  it("records zero examined units when no pin file exists, and still delivers the not-assessed row", () => {
    const { findings, records } = run(`${FIXTURES}/b28-runtime-no-pin`);
    const record = records.find((r) => r.detector === "runtime-interpreter-version")!;
    expect(record).toMatchObject({ status: "not-applicable", unitsExamined: 0, findings: 1 });
    expect(findings.map((f) => f.id)).toContain("RUNTIME-VERSION-00");
  });

  it("counts each pin file as an examined target path", () => {
    const { findings, records } = run(`${FIXTURES}/b28-php-vulnerable-pin`);
    const record = records.find((r) => r.detector === "runtime-interpreter-version")!;
    expect(record).toMatchObject({ status: "ran", unitsExamined: 1, findings: 1 });
    expect(record.examinedUnitIdentities).toEqual([{ producer: "runtime-interpreter-version", kind: "target-path", identity: ".php-version" }]);
    expect(findings.map((f) => f.id)).toContain("RUNTIME-PHP-CVE#.php-version");
  });
});
