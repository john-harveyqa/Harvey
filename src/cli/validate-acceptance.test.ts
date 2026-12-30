// #1573 — the shipping CLI line had no failing direction.
//
// src/acceptance-conservation.ts is proven in depth by its own suite, but everything between `gh`
// and that library — the `--pr` flag parse, the `body,closingIssuesReferences` field list, and
// handing `linkedCloses` to checkAcceptance — was unguarded. MEASURED on this branch before the
// fix: replacing `{ linkedCloses }` with `{ linkedCloses: [] }` in src/cli/validate-acceptance.ts
// left `tsc --noEmit` at exit 0, all 89 tests in src/acceptance-conservation.test.ts passing, and
// `--selftest` at exit 0 — because the self-test hands `linkedCloses` straight to the library and
// never travels the CLI's own wiring. That is the #1407 class: library-level proof, shipping line
// unguarded.
//
// So these drive the REAL CLI as a child process against a stub `gh` on PATH. The stub emulates the
// one behaviour that makes the field list load-bearing: `gh ... --json a,b` returns ONLY the
// requested keys, so dropping `closingIssuesReferences` from the CLI's request makes it vanish here
// exactly as it would against real GitHub.

import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { checkClosedIssue, closeFailureComment, SELFTEST_WORLD } from "../acceptance-conservation.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "validate-acceptance.ts");
const REPO = "acme/widgets";
const HEAD = "1".repeat(40);
const NEW_HEAD = "2".repeat(40);
const MERGE = "3".repeat(40);

// A stand-in for `gh`, faithful in the two ways this gate depends on: it honours `--json` by
// returning only the requested fields, and it fails with GitHub's own "could not resolve to an
// issue" wording for a fixture that is not there, which is the one stderr the CLI is allowed to
// read as "does not exist".
const FAKE_GH = `#!${process.execPath}
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const [kind, verb, id] = args;
// Mutations are RECORDED, never emulated: the --act tests assert which side effects the CLI asked
// for, which is exactly the seam where the #1696 divergence lived.
if ((kind === "issue" && ["edit", "comment", "reopen"].includes(verb)) || (kind === "label" && verb === "create")) {
  if (process.env.HARVEY_GH_LOG) fs.appendFileSync(process.env.HARVEY_GH_LOG, JSON.stringify(args) + "\\n");
  if (kind === "issue" && verb === "comment" && process.env.HARVEY_GH_INPUT_LOG) {
    fs.writeFileSync(process.env.HARVEY_GH_INPUT_LOG, JSON.stringify({ argv: args, input: fs.readFileSync(0, "utf8") }));
  }
  if (kind === "issue" && verb === "edit" && args.includes("--add-label") && process.env.HARVEY_GH_BREAK_COMMENT) fs.chmodSync(process.argv[1], 0o644);
  const write = args.includes("--add-label") ? "add-label" : args.includes("--remove-label") ? "remove-label" : verb;
  if ((process.env.HARVEY_GH_KILL || "") === write) process.kill(process.pid, "SIGKILL");
  if ((process.env.HARVEY_GH_REFUSE || "").split(",").includes(write)) {
    console.error("HTTP 403: refused " + write);
    process.exit(1);
  }
  process.exit(0);
}
if (verb !== "view" || (kind !== "issue" && kind !== "pr")) {
  console.error("stub gh: unexpected invocation: " + args.join(" "));
  process.exit(1);
}
const file = path.join(process.env.HARVEY_GH_FIXTURES, kind + "-" + id + ".json");
if (!fs.existsSync(file)) {
  console.error("could not resolve to an " + (kind === "pr" ? "pull request" : "issue") + " with the number of " + id);
  process.exit(1);
}
let full = JSON.parse(fs.readFileSync(file, "utf8"));
if (Array.isArray(full.$reads)) {
  const counter = file + ".reads";
  const count = fs.existsSync(counter) ? Number(fs.readFileSync(counter, "utf8")) : 0;
  fs.writeFileSync(counter, String(count + 1));
  full = full.$reads[Math.min(count, full.$reads.length - 1)];
}
if (full.$error) {
  console.error(full.$error);
  process.exit(1);
}
// A scoring barrier lets the parent edit live state only after this run read its initial PR.
// The waiting process is the stub child, never vitest's worker. The wait is bounded by the test that
// owns the barrier, which always releases it, rather than by a wall clock: the first of the four
// rapid-edit runs waits out three later CLI start-ups, and under Stryker's instrumentation those
// outlasted a fixed 10 s and turned the guard's dry run red on exit 2 (#1403).
if (full.$pause) {
  const marker = path.join(process.env.HARVEY_GH_FIXTURES, process.env.GITHUB_RUN_ID);
  fs.writeFileSync(marker + ".ready", "");
  const owner = Number(process.env.HARVEY_GH_BARRIER_OWNER);
  while (!fs.existsSync(marker + ".release")) {
    try { process.kill(owner, 0); } catch { console.error("stub gh: scoring barrier owner " + process.env.HARVEY_GH_BARRIER_OWNER + " is gone"); process.exit(1); }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
}
const jqAt = args.indexOf("--jq");
if (jqAt !== -1) {
  if (process.env.HARVEY_GH_KILL === "label-read") {
    fs.writeSync(2, "partial diagnostic\\n");
    process.kill(process.pid, "SIGKILL");
  }
  if (args[jqAt + 1] !== '[.labels[].name] | join(",")') {
    console.error("stub gh: unsupported --jq: " + args[jqAt + 1]);
    process.exit(1);
  }
  process.stdout.write((full.labels || []).map((l) => l.name).join(","));
  process.exit(0);
}
const at = args.indexOf("--json");
const fields = at === -1 ? Object.keys(full) : args[at + 1].split(",");
const out = {};
for (const f of fields) if (f in full) out[f] = full[f];
process.stdout.write(JSON.stringify(out));
`;

const ISSUE_700 = {
  number: 700,
  state: "OPEN",
  body: "## Acceptance\n- the sidebar close is checked\n- the field list is load-bearing\n",
  comments: [],
};

const ISSUE_2189_BODY = `Independent acceptance review of wave 4 at \`e8e401a38b2becfa34d54ac06e885b97a363f1a9\` found a remaining command receipt outcome distinction in \`src/probe-exec.ts\`.

A real child emitting 2 MiB exceeded \`spawnSync\`'s output buffer. The child did start, but the receipt classified \`ENOBUFS\` as \`spawn-failed\`. Only 1,114,112 captured bytes were retained, without an explicit truncation flag. The receipt remained non-success, so this does not establish false acceptance. It does make the command history and output-digest coverage ambiguous.

A related malformed input control found that the receipt parser accepts an outcome combining \`state: timed-out\` and \`exitCode: 0\`; the success predicate correctly rejects it. The parser should enforce coherent outcome fields.

Acceptance:

- Distinguish failures before process start from a started process interrupted by output limits, retaining observed exit/signal/error information without inventing success.
- Explicitly record whether captured stdout/stderr are complete or truncated, and state that their hashes cover captured bytes when completeness is unknown or false.
- Reject contradictory outcome field combinations at the receipt parser boundary.
- Exercise a real output-overflow child and malformed receipt controls, with failing directions; keep all affected receipts non-success and preserve secret redaction.

This bounded follow-up comes from the #2139 same-class census. Existing broader journey and install-execution issues do not own this concrete receipt contract defect. No timeout, buffer, or acceptance threshold should be raised merely to avoid the control.
`;

const ISSUE_2209_BODY = `Independent acceptance of #2138 at \`02e2969143a3e4f8f7f9d196d38dae81f58cd565\` confirms correct production behavior: installed pg_net/http are capability inventory (Info/review), not proof of exploitable outbound access. Actual scanner → assembly → HTML preserves that distinction.

The three existing \`src/scan/supabase-config.test.ts:245\` extension controls remain green when production severity is physically changed from Info to High (baseline/mutation/restored exits 0/0/0). The separate independent shipping-consumer control detects the same mutation (0/1/0). Retain that control in the repository so future regression protection does not depend on a temporary acceptance script.

Acceptance:
- Exercise installed and absent pg_net/http through the shipping scanner, canonical assembly, and rendered report using an owned API fixture.
- Assert installed capability remains Info/review with the provenance limitation and no attacker-controlled URL/exploit claim; absent extensions emit no capability row.
- Physically change the production capability severity to High or remove the limitation: the relevant consumer assertion must fail, then pass after restoration.
- Preserve existing extension controls and run the required local gate.

This is a regression-coverage follow-up, not an observed current exposure-classification defect. Deduplication found only the parent #2138, whose full authorization behavior and six acceptance criteria have independent passing evidence.

Evidence: \`/tmp/harvey-authorization-final-acceptance.json\`; source controls and actual results in \`/private/tmp/harvey-authorization-independent-inverses-n9tyw84m/acceptance-evidence/extension-consumer.ts\`, \`extension-consumer-inverse.json\`, and \`extra-inverses.json\`. The immutable revision and observed exit sequences are retained here because those temporary artifacts are local.
`;

const PLAIN_ACCEPTANCE_ISSUES = [
  { issue: 2189, pr: 940, body: ISSUE_2189_BODY },
  { issue: 2209, pr: 941, body: ISSUE_2209_BODY },
] as const;

function issueFixture(number: number, body: string, linkedPrs: number[] = []): Record<string, unknown> {
  return {
    number,
    state: "OPEN",
    body,
    comments: [],
    closedByPullRequestsReferences: linkedPrs.map((linked) => ({ number: linked })),
  };
}

function disposition(issue: number, count = 4): string {
  return Array.from({ length: count }, (_, index) =>
    `ACCEPTANCE #${issue}.${index + 1} met: src/cli/validate-acceptance.test.ts exercises criterion ${index + 1}`,
  ).join("\n");
}

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function world(fixtures: Record<string, unknown>): { bin: string; fixtureDir: string } {
  const fixtureDir = mkdtempSync(join(tmpdir(), "harvey-gh-fixtures-"));
  dirs.push(fixtureDir);
  for (const [name, value] of Object.entries(fixtures)) {
    writeFileSync(join(fixtureDir, `${name}.json`), JSON.stringify(name.startsWith("pr-") ? { headRefOid: HEAD, ...(value as object) } : value));
  }
  const bin = mkdtempSync(join(tmpdir(), "harvey-gh-bin-"));
  dirs.push(bin);
  const stub = join(bin, "gh");
  writeFileSync(stub, FAKE_GH);
  chmodSync(stub, 0o755);
  return { bin, fixtureDir };
}

// Hosted vitest itself runs under a real PR event. Unrelated local CLI fixtures must not inherit
// that event; freshness controls explicitly supply their own immutable event files below.
function localEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const key of ["GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_REF", "GITHUB_SHA", "HARVEY_LIVENESS_RECEIPT"]) delete env[key];
  return env;
}

// The CLI names its tracker explicitly since GitLab #1385. The suites below were written against the stub
// `gh`, so they run on `--forge github` unless a test names a forge itself.
function run(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number; out: string; stdout: string; stderr: string }> {
  return spawnCli(args.includes("--forge") ? args : ["--forge", "github", ...args], env);
}

function spawnCli(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number; out: string; stdout: string; stderr: string }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(process.execPath, ["--import", join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs"), CLI, ...args], {
      cwd: REPO_ROOT,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => (stdout += chunk));
    child.stderr.on("data", (chunk: string) => (stderr += chunk));
    child.once("error", rejectRun);
    child.once("close", (code) => resolveRun({ code: code ?? 1, out: `${stdout}${stderr}`, stdout, stderr }));
  });
}

function cli(args: string[], fixtures: Record<string, unknown>): Promise<{ code: number; out: string }> {
  const { bin, fixtureDir } = world(fixtures);
  const env = { ...localEnv(), PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: fixtureDir };
  return run(args, env);
}

describe("validate-acceptance CLI — the Development-sidebar close reaches the gate (#1573)", () => {
  // THE FAILING DIRECTION for the shipping line. The PR body carries no closing keyword, so the
  // body parser finds nothing; the ONLY thing that puts #700 on trial is `closingIssuesReferences`
  // travelling from the `gh pr view` field list into checkAcceptance's `linkedCloses`. Revert
  // either half and this exits 0 with a green no-op instead of 1.
  it("fails a PR that closes an issue through the sidebar with no keyword in its body", async () => {
    const r = await cli(["--pr", "900", "--repo", REPO], {
      "pr-900": { body: "Refactors the seeder. refs #700\n", closingIssuesReferences: [{ number: 700 }] },
      "issue-700": ISSUE_700,
    });
    expect(r.code).toBe(1);
    expect(r.out).toContain("1 closing reference(s) — #700");
    expect(r.out).toContain("700.1");
    expect(r.out).toContain("UNMAPPED");
  });

  // NEGATIVE CONTROL for the test above: the same body, the same issue, and the ONLY difference is
  // that GitHub records no close. It must go green — otherwise the assertion above would hold for a
  // PR whose body merely mentions #700, and would pass with the wiring reverted.
  it("green no-ops on the same body when GitHub records no closing reference", async () => {
    const r = await cli(["--pr", "901", "--repo", REPO], {
      "pr-901": { body: "Refactors the seeder. refs #700\n", closingIssuesReferences: [] },
      "issue-700": ISSUE_700,
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("NO-OP");
  });

  it("passes a sidebar close whose dispositions are recorded, so the check is not just 'sidebar = fail'", async () => {
    const r = await cli(["--pr", "902", "--repo", REPO], {
      "pr-902": {
        body: [
          "Refactors the seeder. refs #700",
          "",
          "ACCEPTANCE #700.1 met: src/cli/validate-acceptance.test.ts drives the real CLI",
          "ACCEPTANCE #700.2 met: the stub `gh` honours `--json`, so a dropped field vanishes",
        ].join("\n"),
        closingIssuesReferences: [{ number: 700 }],
      },
      "issue-700": ISSUE_700,
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("every acceptance bullet");
  });

  // The body-keyword path through the same CLI, so a regression that broke `--pr` parsing outright
  // could not hide behind the sidebar cases above.
  it("still fails a PR that closes by keyword with no disposition", async () => {
    const r = await cli(["--pr", "903", "--repo", REPO], {
      "pr-903": { body: "Closes #700\n", closingIssuesReferences: [{ number: 700 }] },
      "issue-700": ISSUE_700,
    });
    expect(r.code).toBe(1);
    expect(r.out).toContain("UNMAPPED");
  });

  it("exits 2 — could not RUN, not failed — when the PR itself cannot be read", async () => {
    const r = await cli(["--pr", "999", "--repo", REPO], { "issue-700": ISSUE_700 });
    expect(r.code).toBe(2);
  });
});

// #1573 criterion 3. The row's first clause used to read "reads the text supplied and nothing else",
// which is false on its own — two sentences later the same row correctly says issue comments WERE
// read. A skimmer keeps the first clause.
describe("validate-acceptance --body-file discloses exactly what it did not consult (#1573)", () => {
  it("names the sidebar as the unchecked half without claiming it read nothing else", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-body-"));
    dirs.push(dir);
    const bodyFile = join(dir, "pr-body.md");
    writeFileSync(bodyFile, "Refactors the seeder. refs #700\n");
    const { bin, fixtureDir } = world({ "issue-700": ISSUE_700 });
    const result = await run(["--body-file", bodyFile, "--repo", REPO], { ...localEnv(), PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: fixtureDir });
    expect(result.code).toBe(0);
    expect(result.out).toContain("NOT ASSESSED");
    expect(result.out).toContain("closingIssuesReferences");
    // The defect: no clause may be false read alone.
    expect(result.out).not.toContain("and nothing else");
    // And the row still has to say what it DID read, or the fix trades one half-truth for another.
    expect(result.out).toContain("Issue comments and every LINKED PR body WERE read");
  });
});

describe("validate-acceptance CLI — standalone Acceptance: labels are criteria-bearing (#2214)", () => {
  for (const sample of PLAIN_ACCEPTANCE_ISSUES) {
    it(`rejects no-stated-criteria for the exact #${sample.issue} body`, async () => {
      const r = await cli(["--pr", String(sample.pr), "--repo", REPO], {
        [`pr-${sample.pr}`]: {
          body: `Closes #${sample.issue}\n\nACCEPTANCE #${sample.issue} no-stated-criteria: the production behavior described by the issue body`,
          closingIssuesReferences: [{ number: sample.issue }],
        },
        [`issue-${sample.issue}`]: issueFixture(sample.issue, sample.body),
      });
      expect(r.code).toBe(1);
      expect(r.out).toContain(`declares \`no-stated-criteria\` but the issue states 4`);
      expect(r.out).toContain(`0/4 criteria dispositioned`);
    });

    it(`passes complete positional mappings for the exact #${sample.issue} body`, async () => {
      const r = await cli(["--pr", String(sample.pr), "--repo", REPO], {
        [`pr-${sample.pr}`]: {
          body: `Closes #${sample.issue}\n\n${disposition(sample.issue)}`,
          closingIssuesReferences: [{ number: sample.issue }],
        },
        [`issue-${sample.issue}`]: issueFixture(sample.issue, sample.body),
      });
      expect(r.code).toBe(0);
      expect(r.out).toContain(`4/4 criteria dispositioned`);
      expect(r.out).toContain(`every acceptance bullet of every issue this PR closes is mapped`);
    });

    it(`treats the Markdown heading equivalent of #${sample.issue} identically`, async () => {
      const markdownBody = sample.body.replace(/^Acceptance:$/m, "## Acceptance");
      const r = await cli(["--pr", String(sample.pr), "--repo", REPO], {
        [`pr-${sample.pr}`]: {
          body: `Closes #${sample.issue}\n\n${disposition(sample.issue)}`,
          closingIssuesReferences: [{ number: sample.issue }],
        },
        [`issue-${sample.issue}`]: issueFixture(sample.issue, markdownBody),
      });
      expect(r.code).toBe(0);
      expect(r.out).toContain(`4/4 criteria dispositioned`);
    });
  }

  it("fails when one bullet from a plain Acceptance: section is unmapped", async () => {
    const r = await cli(["--pr", "942", "--repo", REPO], {
      "pr-942": {
        body: `Closes #2189\n\n${disposition(2189, 3)}`,
        closingIssuesReferences: [{ number: 2189 }],
      },
      "issue-2189": issueFixture(2189, ISSUE_2189_BODY),
    });
    expect(r.code).toBe(1);
    expect(r.out).toContain("2189.4");
    expect(r.out).toContain("UNMAPPED");
  });

  it("preserves linked-venue conservation for a plain Acceptance: section", async () => {
    const r = await cli(["--pr", "943", "--repo", REPO], {
      "pr-943": {
        body: `Closes #2189\n\n${disposition(2189, 2)}`,
        closingIssuesReferences: [{ number: 2189 }],
      },
      "pr-944": {
        body: [
          "ACCEPTANCE #2189.3 met: src/cli/validate-acceptance.test.ts exercises linked criterion 3",
          "ACCEPTANCE #2189.4 met: src/cli/validate-acceptance.test.ts exercises linked criterion 4",
        ].join("\n"),
      },
      "issue-2189": issueFixture(2189, ISSUE_2189_BODY, [944]),
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("2 venues supplied disposition lines");
    expect(r.out).toContain("4/4 criteria dispositioned");
  });

  it("keeps the genuine no-criteria contract: declaration passes and omission fails", async () => {
    const issue = issueFixture(22140, "Please make the scanner faster.\n");
    const declared = await cli(["--pr", "945", "--repo", REPO], {
      "pr-945": {
        body: "Closes #22140\n\nACCEPTANCE #22140 no-stated-criteria: the scanner must complete its documented verification",
        closingIssuesReferences: [{ number: 22140 }],
      },
      "issue-22140": issue,
    });
    expect(declared.code).toBe(0);
    expect(declared.out).toContain("0/0 criteria dispositioned");

    const omitted = await cli(["--pr", "946", "--repo", REPO], {
      "pr-946": { body: "Closes #22140\n", closingIssuesReferences: [{ number: 22140 }] },
      "issue-22140": issue,
    });
    expect(omitted.code).toBe(1);
    expect(omitted.out).toContain("states no acceptance criteria");
  });
});

// #1581. The library proves the venue set is collected in one place; these prove the CLI actually
// FETCHES it. The wiring under test is the `closedByPullRequestsReferences` field on the issue
// request, the `gh pr view` that turns each reference into a body, and the `selfPr` exclusion —
// none of which the library suite travels. The stub honours `--json`, so dropping the field from
// the CLI's request makes the second PR vanish here exactly as it would against real GitHub.
describe("validate-acceptance CLI — an issue closed by TWO PRs is one venue set (#1581)", () => {
  const dispositions = [
    "ACCEPTANCE #700.1 met: src/cli/validate-acceptance.ts fetches every linked PR body",
    "ACCEPTANCE #700.2 met: src/cli/validate-acceptance.test.ts drives the real CLI",
  ];
  const linked = (...numbers: number[]): Record<string, unknown> => ({
    ...ISSUE_700,
    closedByPullRequestsReferences: numbers.map((number) => ({ number })),
  });

  it("fails a PR whose criteria the OTHER linked closing PR also dispositions", async () => {
    const r = await cli(["--pr", "910", "--repo", REPO], {
      "pr-910": { body: `Closes #700\n\n${dispositions.join("\n")}\n`, closingIssuesReferences: [{ number: 700 }] },
      "pr-911": { body: `Closes #700\n\n${dispositions.join("\n")}\n` },
      "issue-700": linked(910, 911),
    });
    expect(r.code).toBe(1);
    expect(r.out).toContain("mapped 2 times");
    expect(r.out).toContain("linked PR #911");
  });

  // NEGATIVE CONTROL for the case above: two linked PRs is not itself the failure — splitting the
  // criteria between them is the normal, passing shape.
  it("passes two linked PRs that disposition one criterion each", async () => {
    const r = await cli(["--pr", "912", "--repo", REPO], {
      "pr-912": { body: `Closes #700\n\n${dispositions[0]}\n`, closingIssuesReferences: [{ number: 700 }] },
      "pr-913": { body: `Closes #700\n\n${dispositions[1]}\n` },
      "issue-700": linked(912, 913),
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("every acceptance bullet");
  });

  // THE selfPr EXCLUSION, as a shipping line with a failing direction: this PR is one of its own
  // issue's linked PRs, so without the exclusion its every criterion reads as mapped twice and a
  // correct PR is rejected.
  it("does not read the PR under test as its own linked venue", async () => {
    const r = await cli(["--pr", "914", "--repo", REPO], {
      "pr-914": { body: `Closes #700\n\n${dispositions.join("\n")}\n`, closingIssuesReferences: [{ number: 700 }] },
      "issue-700": linked(914),
    });
    expect(r.code).toBe(0);
    expect(r.out).toContain("every acceptance bullet");
  });

  // The close path over the same fixtures, so the two CLI paths are watched agreeing rather than
  // each being watched alone. This is the arrangement that broke: PR green, close red.
  it("--closed-issue reaches the same verdict as --pr on the same state", async () => {
    const fixtures = {
      "pr-910": { body: `Closes #700\n\n${dispositions.join("\n")}\n`, closingIssuesReferences: [{ number: 700 }] },
      "pr-911": { body: `Closes #700\n\n${dispositions.join("\n")}\n` },
      "issue-700": { ...linked(910, 911), author: { login: "jharvieux", is_bot: false } },
    };
    expect((await cli(["--closed-issue", "700", "--repo", REPO], fixtures)).code).toBe(1);
    expect((await cli(["--pr", "910", "--repo", REPO], fixtures)).code).toBe(1);
  });
});

// #1696. The gate used to reach two terminal states for one class of error: a first defective close
// was re-opened, a repeat one stood CLOSED behind an `acceptance-unaccounted` label — which is how
// #1285's em-dash close ended silent while #1436's empty one went back in the queue the same hour.
// These drive the real CLI with --act against the stub `gh`, which RECORDS every mutation it is
// asked for: the assertion surface is exactly the side-effect list where the divergence lived.
describe("validate-acceptance --act — ONE terminal state for a failed close (#1696)", () => {
  const author = { login: "jharvieux", is_bot: false };
  const asked = (log: string, ...head: string[]): boolean =>
    log.split("\n").filter(Boolean).map((l) => JSON.parse(l) as string[]).some((a) => head.every((h, i) => a[i] === h));

  async function act(fixtures: Record<string, unknown>, set: Record<string, string> = {}): Promise<{ code: number; log: string; out: string }> {
    const { bin, fixtureDir } = world(fixtures);
    const logFile = join(fixtureDir, "mutations.log");
    writeFileSync(logFile, "");
    const result = await run(["--closed-issue", "700", "--repo", REPO, "--act"], {
      ...localEnv(), PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: fixtureDir, HARVEY_GH_LOG: logFile, ...set,
    });
    return { code: result.code, out: result.out, log: readFileSync(logFile, "utf8") };
  }

  // THE BRANCH THAT CHANGED: label already present, bookkeeping still defective. Under the old
  // "re-open once" rule this was commented and re-labelled but STOOD CLOSED — the silent outcome.
  it("re-opens a repeat failure — a near-miss `met —` close with the label already present", async () => {
    const r = await act({
      "issue-700": {
        ...ISSUE_700,
        author,
        labels: [{ name: "acceptance-unaccounted" }],
        comments: [
          { body: "ACCEPTANCE #700.1 met — src/acceptance-conservation.ts now checks it" },
          { body: "ACCEPTANCE #700.2 met: src/acceptance-conservation.test.ts covers it" },
        ],
      },
    });
    expect(r.code).toBe(1);
    expect(asked(r.log, "issue", "reopen", "700")).toBe(true);
    expect(asked(r.log, "issue", "comment", "700")).toBe(true);
  });

  it("re-opens a first-time failure — a bare click with no ACCEPTANCE lines and no label yet", async () => {
    const r = await act({ "issue-700": { ...ISSUE_700, author, labels: [] } });
    expect(r.code).toBe(1);
    expect(asked(r.log, "issue", "reopen", "700")).toBe(true);
    expect(asked(r.log, "issue", "edit", "700", "--repo", REPO, "--add-label")).toBe(true);
  });

  // The control direction: a well-formed close is not touched, and a stale label is removed rather
  // than left standing as a false statement about the issue.
  it("does not re-open a well-formed close, and removes a stale label", async () => {
    const r = await act({
      "issue-700": {
        ...ISSUE_700,
        author,
        labels: [{ name: "acceptance-unaccounted" }],
        comments: [
          { body: "ACCEPTANCE #700.1 met: src/acceptance-conservation.ts now checks it" },
          { body: "ACCEPTANCE #700.2 met: src/acceptance-conservation.test.ts covers it" },
        ],
      },
    });
    expect(r.code).toBe(0);
    expect(asked(r.log, "issue", "reopen")).toBe(false);
    expect(asked(r.log, "issue", "comment")).toBe(false);
    expect(asked(r.log, "issue", "edit", "700", "--repo", REPO, "--remove-label")).toBe(true);
  });
});

describe("validate-acceptance --act — a label, comment or re-open gh refuses is named, never claimed (GitLab #3980)", () => {
  const author = { login: "jharvieux", is_bot: false };
  const failed = { "issue-700": { ...ISSUE_700, author, labels: [] } };
  const wellFormed = {
    "issue-700": {
      ...ISSUE_700, author, labels: [{ name: "acceptance-unaccounted" }],
      comments: [1, 2].map((n) => ({ body: `ACCEPTANCE #700.${n} met: src/acceptance-conservation.ts checks it` })),
    },
  };
  async function act(fixtures: Record<string, unknown>, set: Record<string, string>): Promise<{ code: number; out: string; acted: string[] }> {
    const { bin, fixtureDir } = world(fixtures);
    const result = await run(["--closed-issue", "700", "--repo", REPO, "--act"], {
      ...localEnv(), PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: fixtureDir, ...set,
    });
    return { code: result.code, out: result.out, acted: result.out.split("\n").filter((line) => line.startsWith("ℹ ACTED:")) };
  }
  const writes = [
    ["create", "label `acceptance-unaccounted` NOT created or updated", "ensured the label"],
    ["add-label", "#700 NOT labelled `acceptance-unaccounted`", "labelled #700"],
    ["comment", "comment NOT posted", "commented"],
    ["reopen", "could not re-open #700", "RE-OPENED"],
  ] as const;

  it.each(writes)("names a refused %s, claims the other writes and not that one", async (write, refused, claim) => {
    const r = await act(failed, { HARVEY_GH_REFUSE: write });
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain(`✗ ${refused} (exit 1): HTTP 403: refused ${write}`);
    expect(r.acted).toHaveLength(writes.length - 1);
    expect(r.acted.join("\n")).not.toContain(claim);
  });

  it("claims every write gh accepts, and none when gh refuses them all", async () => {
    const all = await act(failed, {});
    expect(all.acted, all.out).toHaveLength(writes.length);
    const none = await act(failed, { HARVEY_GH_REFUSE: writes.map(([write]) => write).join(",") });
    expect(none.acted, none.out).toEqual([]);
    for (const [, refused] of writes) expect(none.out).toContain(`✗ ${refused}`);
  });

  it("names a refused label removal and does not say the label was removed", async () => {
    const accepted = await act(wellFormed, {});
    expect(accepted.acted.join("\n"), accepted.out).toContain("removed `acceptance-unaccounted`");
    const refused = await act(wellFormed, { HARVEY_GH_REFUSE: "remove-label" });
    expect(refused.code, refused.out).toBe(0);
    expect(refused.out).toContain("✗ `acceptance-unaccounted` NOT removed from #700 (exit 1): HTTP 403: refused remove-label");
    expect(refused.acted).toEqual([]);
  });

  it("says the read did not complete, and keeps what gh had printed, when a read is ended from outside", async () => {
    const r = await act(failed, { HARVEY_GH_KILL: "label-read" });
    expect(r.out).toContain("treated as unlabelled: partial diagnostic; gh was ended by SIGKILL with no answer, so the read did not complete");
    expect(r.out).not.toContain("may have landed");
  });

  it("says a write may have landed when gh is ended from outside", async () => {
    const r = await act(failed, { HARVEY_GH_KILL: "comment" });
    expect(r.out).toContain("✗ comment NOT posted (exit 1): gh was ended by SIGKILL with no answer, so a write may have landed");
  });
});

describe("validate-acceptance comment argv boundary (#1778)", () => {
  const canary = "harvey-acceptance-comment-canary-1778";
  const failedIssue = {
    ...ISSUE_700,
    body: `## Acceptance\n- credential ${canary} with 'quotes', "double quotes" and \\backslash\n`,
    state: "CLOSED", author: { login: "fixture-reviewer", is_bot: false },
    labels: [{ name: "acceptance-unaccounted" }],
  };

  it("delivers the full failed-close comment on stdin while keeping external criterion prose out of gh argv", async () => {
    const { bin, fixtureDir } = world({ "issue-700": failedIssue });
    const inputLog = join(fixtureDir, "comment.json");
    const log = join(fixtureDir, "mutations.log");
    const result = await run(["--closed-issue", "700", "--repo", REPO, "--act"], {
      ...localEnv(), PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: fixtureDir,
      HARVEY_GH_INPUT_LOG: inputLog, HARVEY_GH_LOG: log,
    });
    expect(result.code).toBe(1);
    const comment = JSON.parse(readFileSync(inputLog, "utf8")) as { argv: string[]; input: string };
    expect(comment.argv).toEqual(["issue", "comment", "700", "--repo", REPO, "--body-file", "-"]);
    const expected = closeFailureComment(checkClosedIssue({ issue: 700, authorIsBot: false }, () => ({ ...failedIssue, state: "CLOSED" }), REPO, SELFTEST_WORLD));
    expect(comment.input).toBe(expected);
    expect(comment.input).toContain(`credential ${canary} with 'quotes', "double quotes" and \\backslash`);
    expect(comment.input).toContain("UNMAPPED");
    expect(comment.input).toContain("\n");
    expect(readFileSync(log, "utf8")).not.toContain(canary);
    expect(readFileSync(log, "utf8")).toContain('["issue","reopen","700"');
  });

  it("keeps a comment spawn failure diagnostic payload-free without mistaking it for an acceptance verdict", async () => {
    const { bin, fixtureDir } = world({ "issue-700": failedIssue });
    const result = await run(["--closed-issue", "700", "--repo", REPO, "--act"], {
      // No fallback executable is available when the fixture removes its own execute bit.
      ...localEnv(), PATH: bin, HARVEY_GH_FIXTURES: fixtureDir,
      HARVEY_GH_BREAK_COMMENT: "1",
    });
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("could not be run");
    expect(result.stderr).toContain("EACCES");
    expect(result.stderr).not.toContain(canary);
    // The existing report intentionally prints criteria on stdout; this repair does not promise
    // general output redaction, only that spawn-error diagnostics do not repeat opaque payloads.
    expect(result.stdout).toContain(canary);
  });
});


/**
 * The shipping PR-mode argv, as the GitHub acceptance workflow dispatched it (`--pr <number> --repo
 * <owner/name>`). That workflow went with the GitHub tree (#1480) and has no GitLab port yet
 * (ci/gitlab/migration-map.json: blocked); the CLI behaviour below is what these tests guard.
 */
function workflowArgs(): string[] {
  return ["--pr", "950", "--repo", REPO];
}

const VALID_BODY = `Closes #700\n\n${disposition(700, 2)}\n`;
const INVALID_BODY = `Closes #700\n\n${disposition(700, 1)}\n`;
function snapshot(body = VALID_BODY, head = HEAD, closingIssuesReferences: unknown[] = [{ number: 700 }]): Record<string, unknown> {
  return { body, headRefOid: head, closingIssuesReferences };
}

function eventEnv(w: ReturnType<typeof world>, action = "edited", head = HEAD, runId = "2204"): NodeJS.ProcessEnv {
  const eventPath = join(w.fixtureDir, `${runId}.event.json`);
  writeFileSync(eventPath, JSON.stringify({ action, number: 950, repository: { full_name: REPO }, pull_request: { head: { sha: head } } }));
  return {
    ...localEnv(), PATH: `${w.bin}:${process.env.PATH ?? ""}`, HARVEY_GH_FIXTURES: w.fixtureDir,
    GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: eventPath, GITHUB_RUN_ID: runId, GITHUB_RUN_ATTEMPT: "1",
    GITHUB_REF: "refs/pull/950/merge", GITHUB_SHA: MERGE, HARVEY_LIVENESS_RECEIPT: join(w.fixtureDir, `${runId}.receipt`),
    HARVEY_GH_BARRIER_OWNER: String(process.pid),
  };
}

async function workflowCli(reads: Record<string, unknown>[], action = "edited", head = HEAD): ReturnType<typeof run> {
  const w = world({ "pr-950": { $reads: reads }, "issue-700": ISSUE_700 });
  return run(workflowArgs(), eventEnv(w, action, head));
}

function provenance(out: string): Record<string, unknown>[] {
  return out.split("\n").filter((line) => line.startsWith("ACCEPTANCE_INPUT ")).map((line) => JSON.parse(line.slice("ACCEPTANCE_INPUT ".length)) as Record<string, unknown>);
}

// The barrier waits for the run to reach its scoring lookup OR to exit. It has no wall clock of its
// own: a fixed budget from spawn counts a tsx cold start, which host load stretches without bound
// (#1507, same class as #1474). A run that exits before its marker can never reach it, so that is
// the loud failure; a run that is merely slow is waited for, and vitest's test timeout is the backstop.
async function scoringBarrier(w: ReturnType<typeof world>, runId: string, started: Promise<unknown>): Promise<void> {
  const marker = join(w.fixtureDir, `${runId}.ready`);
  let exited = false;
  const markExited = (): void => { exited = true; };
  started.then(markExited, markExited);
  while (!existsSync(marker) && !exited) await new Promise((resolveWait) => setTimeout(resolveWait, 20));
  expect(existsSync(marker), `run ${runId} must reach the real issue-scoring lookup before exiting`).toBe(true);
}

function releaseScoring(w: ReturnType<typeof world>, runId: string): void {
  writeFileSync(join(w.fixtureDir, `${runId}.release`), "");
}

describe("acceptance PR mode — concurrent events score current PR inputs (#2204)", () => {
  it("leaves synchronize and edited runs green for a stable valid body with distinct run provenance", async () => {
    const w = world({ "pr-950": snapshot(), "issue-700": ISSUE_700 });
    const results = await Promise.all(["synchronize", "edited"].map((action, index) =>
      run(workflowArgs(), eventEnv(w, action, HEAD, String(22040 + index))),
    ));
    for (const [index, result] of results.entries()) {
      expect(result.code, result.out).toBe(0);
      expect(provenance(result.out)).toEqual(["before", "after"].map((phase) => ({
        phase, event: "pull_request", action: index === 0 ? "synchronize" : "edited", run: String(22040 + index), attempt: "1",
        ref: "refs/pull/950/merge", sha: MERGE, repo: REPO, pr: 950, expectedHead: HEAD, head: HEAD,
        bodySha256: createHash("sha256").update(VALID_BODY).digest("hex"), bodyBytes: Buffer.byteLength(VALID_BODY), closingRefs: ["#700"],
      })));
    }
  });

  it("rejects both the in-flight valid score and a newer body-edit run when one criterion becomes unmapped", async () => {
    const w = world({ "pr-950": snapshot(), "issue-700": { ...ISSUE_700, $pause: true } });
    const oldRun = run(workflowArgs(), eventEnv(w, "synchronize", HEAD, "22042"));
    let newRun: ReturnType<typeof run> | undefined;
    let barrierError: unknown;
    try {
      await scoringBarrier(w, "22042", oldRun);
      writeFileSync(join(w.fixtureDir, "pr-950.json"), JSON.stringify(snapshot(INVALID_BODY)));
      newRun = run(workflowArgs(), eventEnv(w, "edited", HEAD, "22043"));
      await scoringBarrier(w, "22043", newRun);
    } catch (error) {
      barrierError = error;
    } finally {
      releaseScoring(w, "22042");
      releaseScoring(w, "22043");
    }
    const [oldResult, newResult] = await Promise.all([oldRun, newRun!]);
    if (barrierError) throw barrierError;
    expect(oldResult.code, oldResult.out).toBe(1);
    expect(oldResult.out).toContain("exact body changed");
    expect(newResult.code, newResult.out).toBe(1);
    expect(newResult.out).toContain("UNMAPPED");
    expect(newResult.out).toContain("700.2");
    expect(existsSync(join(w.fixtureDir, "22042.receipt"))).toBe(false);
  });

  it("requires a fresh source-head verdict after a head-only push with unchanged body", async () => {
    const old = await workflowCli([snapshot(VALID_BODY, NEW_HEAD)], "edited", HEAD);
    const current = await workflowCli([snapshot(VALID_BODY, NEW_HEAD)], "synchronize", NEW_HEAD);
    expect(old.code, old.out).toBe(1);
    expect(old.out).toContain("differs from this event's source head");
    expect(current.code, current.out).toBe(0);
    expect(provenance(current.out)[1]?.head).toBe(NEW_HEAD);
  });

  it("allows rapid repeated edits to finish, with only stable final input producing green", async () => {
    const w = world({ "pr-950": snapshot(), "issue-700": { ...ISSUE_700, $pause: true } });
    const runs: ReturnType<typeof run>[] = [];
    let barrierError: unknown;
    try {
      for (let index = 0; index < 4; index++) {
        writeFileSync(join(w.fixtureDir, "pr-950.json"), JSON.stringify(snapshot(`${VALID_BODY}\nrevision ${index}\n`)));
        const id = String(22050 + index);
        runs.push(run(workflowArgs(), eventEnv(w, index === 0 ? "synchronize" : "edited", HEAD, id)));
        await scoringBarrier(w, id, runs[index]!);
      }
    } catch (error) {
      barrierError = error;
    } finally {
      for (let index = 0; index < runs.length; index++) releaseScoring(w, String(22050 + index));
    }
    const results = await Promise.all(runs);
    if (barrierError) throw barrierError;
    expect(results.map((result) => result.code)).toEqual([1, 1, 1, 0]);
    expect(results.map((result) => provenance(result.out).length)).toEqual([2, 2, 2, 2]);
  });

  // #1403: the barrier has no wall clock, so its only bound is the owner. A stub whose owner is gone
  // must give up promptly rather than wait forever on a release nobody will write.
  it("ends a paused stub whose barrier owner has exited instead of waiting on it", async () => {
    const w = world({ "issue-700": { ...ISSUE_700, $pause: true } });
    const gone = spawn(process.execPath, ["-e", ""]);
    await new Promise((done) => gone.once("close", done));
    const stub = spawn(join(w.bin, "gh"), ["issue", "view", "700", "--json", "body"], { env: { ...eventEnv(w, "edited", HEAD, "22060"), HARVEY_GH_BARRIER_OWNER: String(gone.pid) } });
    let stderr = "";
    stub.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
    const code = await new Promise<number | null>((done) => stub.once("close", done));
    expect(existsSync(join(w.fixtureDir, "22060.ready")), "the stub reached its barrier").toBe(true);
    expect(code).toBe(1);
    expect(stderr).toContain(`scoring barrier owner ${gone.pid} is gone`);
  });

  it("fails a source-head change during scoring even when the body and close set are unchanged", async () => {
    const r = await workflowCli([snapshot(), snapshot(VALID_BODY, NEW_HEAD)]);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("source head changed during acceptance scoring");
  });

  it("fails an exact-body change during scoring even when whitespace is the only change", async () => {
    const r = await workflowCli([snapshot(), snapshot(`${VALID_BODY} `)]);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("exact body changed during acceptance scoring");
  });

  it("fails a close-set change during scoring even with an unchanged valid body", async () => {
    const r = await workflowCli([snapshot(), snapshot(VALID_BODY, HEAD, [{ number: 700 }, { number: 701 }])]);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("closing references changed during acceptance scoring");
  });

  it("normalizes closing-reference order, duplicates and repository casing before freshness comparison", async () => {
    const local = { number: 700, repository: { name: "Widgets", owner: { login: "ACME" } } };
    const other = { number: 701, repository: { name: "OTHER", owner: { login: "ACME" } } };
    const body = `${VALID_BODY}\n${disposition(701, 1)}`;
    const w = world({
      "pr-950": { $reads: [snapshot(body, HEAD, [local, other]), snapshot(body, HEAD, [{ ...other, repository: { name: "other", owner: { login: "acme" } } }, { number: 700 }, local])] },
      "issue-700": ISSUE_700, "issue-701": issueFixture(701, "## Acceptance\n- cross-repository criterion\n"),
    });
    const r = await run(workflowArgs(), eventEnv(w));
    expect(r.code, r.out).toBe(0);
    expect(provenance(r.out)[1]?.closingRefs).toEqual(["#700", "acme/other#701"]);
  });

  it("reads one disposition venue when body and GitHub use different repository casing", async () => {
    const w = world({
      "pr-950": snapshot("Closes ACME/Other#701\n", HEAD, [{ number: 701, repository: { name: "Other", owner: { login: "ACME" } } }]),
      "issue-701": { ...issueFixture(701, "## Acceptance\n- cross-repository criterion\n"), comments: [{ body: disposition(701, 1) }] },
    });
    const r = await run(workflowArgs(), eventEnv(w));
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("1 closing reference(s)");
    expect(provenance(r.out)[1]?.closingRefs).toEqual(["acme/other#701"]);
  });

  it("rechecks a no-op before recording its liveness receipt", async () => {
    const r = await workflowCli([snapshot("Only commentary", HEAD, []), snapshot("Closes #700", HEAD, [{ number: 700 }])]);
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("exact body changed");
    expect(r.out).not.toContain("NO-OP");
  });

  for (const broken of [
    { name: "failed read", value: { $error: "upstream unavailable" } },
    { name: "missing head", value: { body: VALID_BODY, closingIssuesReferences: [{ number: 700 }] } },
    { name: "missing body", value: { headRefOid: HEAD, closingIssuesReferences: [{ number: 700 }] } },
    { name: "missing close set", value: { headRefOid: HEAD, body: VALID_BODY } },
    { name: "malformed close reference", value: snapshot(VALID_BODY, HEAD, [{ number: "700" }]) },
    { name: "malformed close repository", value: snapshot(VALID_BODY, HEAD, [{ number: 700, repository: null }]) },
  ]) {
    it(`refuses an unreadable final PR snapshot: ${broken.name}`, async () => {
      const r = await workflowCli([snapshot(), broken.value]);
      expect(r.code, r.out).toBe(2);
      expect(r.out).not.toContain("every acceptance bullet of every issue this PR closes is mapped");
    });
  }

  it("refuses a missing or mismatched pull_request event instead of silently dropping source-head binding", async () => {
    const w = world({ "pr-950": snapshot(), "issue-700": ISSUE_700 });
    const env = eventEnv(w);
    writeFileSync(env.GITHUB_EVENT_PATH!, JSON.stringify({ number: 951, repository: { full_name: REPO }, pull_request: { head: { sha: HEAD } } }));
    const mismatch = await run(workflowArgs(), env);
    expect(mismatch.code, mismatch.out).toBe(2);
    expect(mismatch.out).toContain("does not identify this repository, PR and source head");
    rmSync(env.GITHUB_EVENT_PATH!);
    const missing = await run(workflowArgs(), env);
    expect(missing.code, missing.out).toBe(2);
    expect(missing.out).toContain("event cannot be read");
  });
});

// #1048. The negative control for a DECLARED follow-up, through the shipping CLI and its real
// `lookup()` against the stub forge: a `follow-up: #N` that resolves to nothing fails (exit 1), one
// that resolves to an OPEN issue passes (exit 0), and `--seed-follow-up` plants the dangling case
// into a healthy body so CI can prove the gate still fails on it.
describe("validate-acceptance CLI — a declared follow-up must be a filed follow-up (#1048)", () => {
  function bodyFile(body: string): string {
    const dir = mkdtempSync(join(tmpdir(), "harvey-body-"));
    dirs.push(dir);
    const file = join(dir, "mr-body.md");
    writeFileSync(file, body);
    return file;
  }

  it("passes a `follow-up:` line that resolves to an OPEN issue", async () => {
    const r = await cli(["--body-file", bodyFile("Refactors the seeder. refs #700\n\nfollow-up: #700\n"), "--repo", REPO], { "issue-700": { ...ISSUE_700, labels: [{ name: "P2" }, { name: "sonnet" }] } });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("✓ follow-up #700");
    expect(r.out).toContain("#700 is OPEN");
    expect(r.out).toContain("#700 carries P2");
  });

  it("NEGATIVE CONTROL: fails a `follow-up:` line that resolves to an OPEN issue with no priority label (GitLab #2592)", async () => {
    const r = await cli(["--body-file", bodyFile("Refactors the seeder. refs #700\n\nfollow-up: #700\n"), "--repo", REPO], { "issue-700": { ...ISSUE_700, labels: [{ name: "sonnet" }] } });
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("#700 carries no priority label");
  });

  it("NEGATIVE CONTROL: fails a `follow-up:` line that resolves to no issue — reported, never filed", async () => {
    const r = await cli(["--body-file", bodyFile("Refactors the seeder. refs #700\n\nfollow-up: #701\n"), "--repo", REPO], { "issue-700": ISSUE_700 });
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("✗ follow-up #701");
    expect(r.out).toContain("#701 does not exist");
  });

  it("NEGATIVE CONTROL: fails a `follow-up:` line that resolves to a CLOSED issue", async () => {
    const r = await cli(["--body-file", bodyFile("refs #700\n\nfollow-up: #702\n"), "--repo", REPO], { "issue-700": ISSUE_700, "issue-702": { ...ISSUE_700, number: 702, state: "CLOSED" } });
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("#702 is CLOSED");
  });

  it("--seed-follow-up plants a dangling follow-up into a healthy body and the gate exits 1", async () => {
    const healthy = bodyFile(`Closes #700\n\n${disposition(700, 2)}\n`);
    const unseeded = await cli(["--body-file", healthy, "--repo", REPO], { "issue-700": ISSUE_700 });
    expect(unseeded.code, unseeded.out).toBe(0);
    const seeded = await cli(["--body-file", healthy, "--repo", REPO, "--seed-follow-up", "701"], { "issue-700": ISSUE_700 });
    expect(seeded.code, seeded.out).toBe(1);
    expect(seeded.out).toContain("SEEDED VIOLATION: appended `follow-up: #701`");
    expect(seeded.out).toContain("#701 does not exist");
  });
});

// GitLab #1385 — the shipping `--forge gitlab` line, driven as a child process against a stub `glab` on PATH,
// so the flag parse, the project resolution, the MR read and the exit codes are watched, not only the reader.
// The stub serves `glab api <path>` from one fixture map keyed by the path without its query, answers [] past
// page 1, records every call, and answers anything unlisted with GitLab's exact not-found.
const FAKE_GLAB = `#!${process.execPath}
const fs = require("node:fs");
const [verb, path] = process.argv.slice(2);
if (process.env.HARVEY_GLAB_LOG) fs.appendFileSync(process.env.HARVEY_GLAB_LOG, process.argv.slice(2).join(" ") + "\\n");
if (verb !== "api" || process.argv.slice(4).join(" ") !== "--include") { console.error("stub glab: unexpected invocation"); process.exit(1); }
const fixtures = JSON.parse(fs.readFileSync(process.env.HARVEY_GLAB_FIXTURES, "utf8"));
const [route, query = ""] = path.split("?");
const page = Number((/(?:^|&)page=(\\d+)/.exec(query) || [])[1] || "1");
if (route === "../graphql") {
  // GitLab #2716: the rendered page of the issue the query names, served empty (it adds no criterion).
  const iid = (/issue\\(iid:"(\\d+)"\\)/.exec(decodeURIComponent(query.replace(/^query=/, ""))) || [])[1];
  const found = fixtures["projects/42/issues/" + iid];
  process.stdout.write(JSON.stringify({ data: { project: { issue: found && found.$status === undefined ? { description: found.description, descriptionHtml: "" } : null } } }));
  process.exit(0);
}
if (!(route in fixtures)) { process.stdout.write('{"message":"404 Not found"}'); console.error("glab: 404 Not found (HTTP 404)"); process.exit(1); }
let value = fixtures[route];
// $after: the failure is answered once, and every later call to the route gets $after.
if (value && value.$after !== undefined) {
  const mark = process.env.HARVEY_GLAB_FIXTURES + ".answered";
  if (fs.existsSync(mark)) value = value.$after;
  else fs.writeFileSync(mark, "");
}
if (value && value.$status !== undefined) { process.stdout.write(value.$stdout); console.error(value.$stderr); process.exit(value.$status); }
process.stdout.write(JSON.stringify(Array.isArray(value) && page > 1 ? [] : value));
`;

describe("validate-acceptance --forge gitlab (GitLab #1385)", () => {
  const SHA = "4".repeat(40);
  const project = { id: 42, path_with_namespace: "acme/widgets" };
  const issue = (iid: number, extra: Record<string, unknown> = {}) => ({ iid, state: "opened", description: ISSUE_700.body, labels: ["P2"], web_url: `https://gitlab.example/acme/widgets/-/issues/${iid}`, ...extra });
  const mr = (description: string) => ({ "projects/42/merge_requests/7": { iid: 7, sha: SHA, description } });
  const issueAt = (iid: number, extra: Record<string, unknown> = {}, related: unknown[] = []) => ({
    [`projects/42/issues/${iid}`]: issue(iid, extra), [`projects/42/issues/${iid}/notes`]: [], [`projects/42/issues/${iid}/related_merge_requests`]: related,
  });

  async function gitlab(args: string[], fixtures: Record<string, unknown>): Promise<{ code: number; out: string; calls: string[] }> {
    const dir = mkdtempSync(join(tmpdir(), "harvey-glab-"));
    dirs.push(dir);
    const stub = join(dir, "glab");
    writeFileSync(stub, FAKE_GLAB);
    chmodSync(stub, 0o755);
    writeFileSync(join(dir, "fixtures.json"), JSON.stringify({ "projects/:id": project, ...fixtures }));
    const log = join(dir, "calls.log");
    writeFileSync(log, "");
    const r = await spawnCli(args, { ...localEnv(), PATH: `${dir}:${process.env.PATH ?? ""}`, HARVEY_GLAB_FIXTURES: join(dir, "fixtures.json"), HARVEY_GLAB_LOG: log });
    return { code: r.code, out: r.out, calls: readFileSync(log, "utf8").split("\n").filter(Boolean) };
  }

  it("exits 2 naming both forges when --forge is absent, before reading anything", async () => {
    const r = await gitlab(["--mr", "7"], mr(""));
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("--forge gitlab");
    expect(r.calls).toEqual([]);
  });

  it("refuses --act on GitLab with exit 2 before any read, so nothing is written there", async () => {
    const r = await gitlab(["--forge", "gitlab", "--closed-issue", "700", "--act"], issueAt(700));
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("--act (comment, label, re-open) is GitHub-only");
    expect(r.calls).toEqual([]);
  });

  it("passes an MR whose ACCEPTANCE lines map every criterion, and fails the same MR with one dropped", async () => {
    const pass = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700) });
    expect(pass.code, pass.out).toBe(0);
    expect(pass.out).toContain("GitLab project acme/widgets (id 42)");
    expect(pass.out).toContain("1 closing reference(s) — #700");
    expect(pass.calls).toContain("api projects/42/merge_requests/7 --include");
    const dropped = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 1)}\n`), ...issueAt(700) });
    expect(dropped.code, dropped.out).toBe(1);
    expect(dropped.out).toContain("UNMAPPED");
  });

  it("green no-ops an MR that only refers to an issue, and says so", async () => {
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr("Does a thing. refs #700\n"), ...issueAt(700) });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("NO-OP");
  });

  // The two permanent-limit fixtures carry the retry-after line src/rate-limit-retry.ts appends, so the run ends at
  // once instead of after 127 s of real waits; the header glab really prints is the next test.
  it.each([
    ["a rate limit on the issue", { "projects/42/issues/700": { $status: 1, $stdout: '{"message":"429 Too Many Requests"}', $stderr: "glab: 429 Too Many Requests (HTTP 429)\nretry-after: 121" } }],
    ["an empty answer for the MR", { "projects/42/merge_requests/7": { $status: 0, $stdout: "", $stderr: "" } }],
    ["a missing project", { "projects/:id": { $status: 1, $stdout: '{"message":"404 Project Not Found"}', $stderr: "glab: 404 Project Not Found (HTTP 404)" } }],
  ])("exits 2, could not run, on %s", async (_name, broken) => {
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700), ...broken });
    expect(r.code, r.out).toBe(2);
    expect(r.out).not.toContain("✓ every acceptance bullet");
  });

  // Answered once: a run that does not read the header retries after 1 s, gets the $after notes and passes.
  it("honours the Retry-After header glab prints with --include (GitLab #3507)", async () => {
    const stdout = 'HTTP/2.0 429 Too Many Requests\nContent-Type: text/plain\r\nRetry-After: 121\r\n\r\nRetry later\n';
    const notes = "projects/42/issues/700/notes";
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700), [notes]: { $status: 1, $stdout: stdout, $stderr: "glab: HTTP 429", $after: [] } });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("GitLab rate limit: answered HTTP 429 with Retry-After 121 s");
    expect(r.calls.filter((c) => c.startsWith(`api ${notes}?`))).toHaveLength(1);
  });

  it("says a rate limit that will not clear left GitLab unread, which is not an acceptance failure (GitLab #3441)", async () => {
    const limited = { $status: 1, $stdout: "Retry later", $stderr: "glab: HTTP 429\nretry-after: 121" };
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700), "projects/42/issues/700": limited });
    expect(r.code, r.out).toBe(2);
    expect(r.out).toContain("the gate could not read GitLab, so there is no acceptance verdict (this is not an acceptance failure)");
    expect(r.out).toContain("`glab api projects/42/issues/700` and everything after it was not fetched");
  });

  it.each([
    ["a plain-text body", "Retry later", "glab: HTTP 429"],
    ["a JSON message", '{"message":"429 Too Many Requests"}', "glab: 429 Too Many Requests (HTTP 429)"],
  ])("reads again after glab's HTTP 429 line for %s, and gives the verdict (GitLab #3441)", async (_name, $stdout, $stderr) => {
    const notes = "projects/42/issues/700/notes";
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`refs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700), [notes]: { $status: 1, $stdout, $stderr, $after: [] } });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("GitLab answered 429 (rate limit); retrying in 1 s");
    expect(r.calls.filter((c) => c.startsWith(`api ${notes}?`))).toHaveLength(2);
  });

  it("fails a follow-up that is missing, closed or unrated, each by name", async () => {
    const body = `refs #700\n\n${disposition(700, 2)}\nfollow-up: #701\nfollow-up: #702\nfollow-up: #703\n`;
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(body), ...issueAt(700), ...issueAt(702, { state: "closed" }), ...issueAt(703, { labels: ["sonnet"] }) });
    expect(r.code, r.out).toBe(1);
    expect(r.out).toContain("#701 does not exist");
    expect(r.out).toContain("#702 is CLOSED");
    expect(r.out).toContain("#703 carries no priority label");
  });

  it("--closed-issue reads the merged MR that dispositions the issue, and fails a bare close", async () => {
    const related = [{ iid: 7, project_id: 42, state: "merged", description: `refs #700\n\n${disposition(700, 2)}\n` }];
    const done = await gitlab(["--forge", "gitlab", "--closed-issue", "700"], issueAt(700, { state: "closed" }, related));
    expect(done.code, done.out).toBe(0);
    expect(done.out).toContain("linked PR !7");
    const bare = await gitlab(["--forge", "gitlab", "--closed-issue", "700"], issueAt(700, { state: "closed" }));
    expect(bare.code, bare.out).toBe(1);
    expect(bare.out).toContain("UNMAPPED");
  });

  // !478 round 1, 478-S1-1: the shipping line passes `localOnly`, so a reference into another project is
  // disclosed and never requested.
  it("never requests another project named in the MR description, and discloses it", async () => {
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], { ...mr(`Closes victim-group/secret#7\nrefs #700\n\n${disposition(700, 2)}\n`), ...issueAt(700) });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("NOT ASSESSED  closing reference `victim-group/secret#7` names an issue in another project");
    // GitLab #2716: the rendered page is read over GraphQL, and its query names the pinned project only.
    const pages = r.calls.filter((c) => c.startsWith("api ../graphql?query=")).map((c) => decodeURIComponent(c.slice("api ../graphql?query=".length).replace(/ --include$/, "")));
    expect(pages).toEqual(['{project(fullPath:"acme/widgets"){issue(iid:"700"){description descriptionHtml}}}']);
    expect(r.calls.filter((c) => c !== "api projects/:id --include" && !c.startsWith("api projects/42/") && !c.startsWith("api ../graphql?query="))).toEqual([]);
  });

  // 478-R1-1: the shipping line orders the MR under test by its merge time against the slice MR merged before it.
  it("passes a merged completing MR over an earlier slice MR's lines for the same criteria", async () => {
    const slice = { iid: 3, project_id: 42, state: "merged", merged_at: "2026-12-03T10:00:00Z", description: `refs #700\n\n${disposition(700, 1)}\nACCEPTANCE #700.2 split: remainder #701.\nfollow-up: #701\n` };
    const done = `refs #700\n\n${disposition(700, 2)}\n`;
    const r = await gitlab(["--forge", "gitlab", "--mr", "7"], {
      "projects/42/merge_requests/7": { iid: 7, sha: SHA, description: done, state: "merged", merged_at: "2026-12-05T10:00:00Z" },
      ...issueAt(700, {}, [slice, { iid: 7, project_id: 42, state: "merged", merged_at: "2026-12-05T10:00:00Z", description: done }]),
    });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain("LATER MR SUPERSEDES (GitLab #1385)");
  });
});
