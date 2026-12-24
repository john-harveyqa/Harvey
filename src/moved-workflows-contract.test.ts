// GitLab #2852: six GitLab jobs moved to hosted workflows. On GitLab each job's body, gate wrappers, trigger and
// failure status were pinned by the pipeline contract (ci/gitlab/validate-migration.mjs); that pinning left with
// the jobs. This file is its replacement: one table, keyed by workflow file and job, and a checker that reads the
// real file, so a gate removed, a command dropped, a step made optional, a trigger changed or an artifact
// narrowed fails here instead of leaving every check green.
//
// The checker is a pure function of a workflow's text, so the negative controls below plant each mutation in
// the real text and require the checker to name it.

import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

interface Upload {
  readonly name: string;
  readonly path: string;
  readonly retention: number;
}

interface Row {
  readonly file: string;
  readonly job: string;
  readonly step: string;
  readonly timeout: number;
  readonly cron: string | null;
  /** The exact lines of the heredoc, between its delimiters. */
  readonly body: readonly string[];
  readonly upload: Upload | null;
  /** The command step's exact env, or null for a step that carries none (GitLab #2863). */
  readonly env: Readonly<Record<string, string>> | null;
  /** The reviewed `container.options`, where the job needs more than `--init` (GitLab #3296). */
  readonly containerOptions?: string;
}

const WRAPPER = "$AS_NODE bash -euo pipefail <<'HARVEY_CI_SCRIPT'";
const END = "HARVEY_CI_SCRIPT";
// The one spelling src/acceptance-workflow-contract.test.ts holds for the unprivileged launcher.
const AS_NODE = "env -u GITHUB_OUTPUT -u GITHUB_ENV -u GITHUB_PATH -u GITHUB_STATE -u GITHUB_STEP_SUMMARY ci/gitlab/run-unprivileged.sh";
const CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";
// GitLab #2863 (operator ruling 2026-12-12): the job's own read-only token lifts api.github.com's unauthenticated
// limit for the two advisory checks, on their command step only. src/acceptance-workflow-contract.test.ts holds
// every place any workflow reads the token.
const ADVISORY_ENV = { HARVEY_GITHUB_ADVISORY_TOKEN: "${{ github.token }}" };
// 81-R1-1: the checkout step exactly. With persist-credentials true or absent, actions/checkout stores the job's token as
// a git credential that every later step can read, with no `github.token` expression for any contract to see.
const CHECKOUT_STEP = { uses: CHECKOUT, with: { "fetch-depth": 0, "persist-credentials": false } };
/** JSON with every mapping's keys sorted, so two values compare equal whatever order their keys were written in. */
const canonical = (value: unknown): string => JSON.stringify(value, (_k, v: unknown) => (v !== null && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => a.localeCompare(b))) : v));

// GitLab#2944: the ratchet row and the two seeded controls run only when the receipt exists (a failed run or receipt
// step leaves none), and otherwise print NOT EVALUATED and exit 4, so each row reads FAIL and none reads as a pass.
const WITH_RECEIPT_LINE = `with_receipt='if [ ! -f coverage/light/receipt.json ]; then printf "%s: NOT EVALUATED (exit 4): no light receipt at coverage/light/receipt.json (the coverage run or the receipt step failed first)\\n" "$1"; exit 4; fi; shift; exec "$@"'`;

const ROWS: readonly Row[] = [
  {
    file: "freshness.yml",
    job: "freshness",
    step: "Advisory and runtime feed freshness",
    timeout: 30,
    cron: "23 5 * * *",
    body: [
      "osv=0",
      "runtime=0",
      "tools/harvey-tsx src/cli/osv-staleness.ts 2>&1 | tee osv-staleness.log || osv=$?",
      "env -u HARVEY_GITHUB_ADVISORY_TOKEN tools/harvey-tsx src/cli/runtime-feed-staleness.ts 2>&1 | tee runtime-feed-staleness.log || runtime=$?",
      'if [ "$osv" -eq 1 ] || [ "$runtime" -eq 1 ]; then status=1; elif [ "$osv" -ne 0 ]; then status=$osv; else status=$runtime; fi',
      'exit "$status"',
    ],
    upload: { name: "freshness-logs", path: "osv-staleness.log\nruntime-feed-staleness.log\n", retention: 30 },
    env: ADVISORY_ENV,
  },
  {
    file: "coverage-light.yml",
    job: "coverage-light",
    step: "Light-suite coverage and ratchet",
    timeout: 60,
    cron: "41 4 * * 3",
    body: [
      "source ci/gitlab/independent-gates.sh",
      "gate coverage-run pnpm coverage:light",
      "gate coverage-receipt tools/harvey-tsx src/cli/coverage-ratchet.ts receipt --consumer light",
      WITH_RECEIPT_LINE,
      'gate coverage-ratchet bash -c "$with_receipt" _ coverage-ratchet tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light',
      'gate coverage-seeded-regression bash -c "$with_receipt" _ coverage-seeded-regression ci/gitlab/expect-failure.sh --exit 1 "seeded coverage threshold regression" tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light --seed regression',
      'gate coverage-seeded-denominator-deletion bash -c "$with_receipt" _ coverage-seeded-denominator-deletion ci/gitlab/expect-failure.sh --exit 1 "seeded coverage denominator deletion" tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light --seed denominator-deletion',
      "if [ -f coverage/light/receipt.json ]; then cp coverage.baseline.json coverage/light/baseline.next.json; fi",
      "if [ -f coverage/light/receipt.json ]; then tools/harvey-tsx src/cli/coverage-ratchet.ts update --consumer light --baseline coverage/light/baseline.next.json || rm -f coverage/light/baseline.next.json; fi",
      "gates_verdict coverage-run coverage-receipt coverage-ratchet coverage-seeded-regression coverage-seeded-denominator-deletion",
    ],
    upload: { name: "coverage-light-${{ github.sha }}", path: "coverage/", retention: 30 },
    env: null,
    // GitLab #3296: without the memory, swap and process caps a runaway test takes the runner and the log with it.
    containerOptions: "--init --memory=14g --memory-swap=14g --pids-limit=8192",
  },
  {
    file: "semgrep-fixture-drift.yml",
    job: "semgrep-fixture-drift",
    step: "Semgrep corpus rebuild compared in full",
    timeout: 20,
    cron: "47 4 * * 3",
    body: ["source ci/gitlab/install-mechanical-binaries.sh", "pnpm semgrep-fixture-drift"],
    upload: null,
    env: null,
  },
  {
    file: "semantic-freshness.yml",
    job: "semantic-freshness",
    step: "Semantic recall freshness",
    timeout: 20,
    cron: null,
    body: [
      "source ci/gitlab/independent-gates.sh",
      "gate semantic-freshness pnpm validate:semantic-freshness",
      "gate semantic-freshness-future-clock ci/gitlab/semantic-freshness-negative-control.sh",
      "gates_verdict semantic-freshness semantic-freshness-future-clock",
    ],
    upload: null,
    env: null,
  },
  {
    file: "osv-staleness.yml",
    job: "osv-staleness",
    step: "OSV staleness",
    timeout: 20,
    cron: null,
    body: ["set -o pipefail; tools/harvey-tsx src/cli/osv-staleness.ts 2>&1 | tee osv-staleness.log"],
    upload: { name: "osv-staleness-log", path: "osv-staleness.log", retention: 14 },
    env: ADVISORY_ENV,
  },
  {
    file: "site-smoke.yml",
    job: "site-smoke",
    step: "Production smoke",
    timeout: 20,
    cron: null,
    body: ["pnpm site-smoke"],
    upload: null,
    env: null,
  },
];

const read = (file: string): string => readFileSync(join(import.meta.dirname, "..", ".github", "workflows", file), "utf8");

type Doc = Record<string, unknown>;
const obj = (value: unknown): Doc => (value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Doc) : {});

/** Everything the row pins, named when the text does not hold it. Empty means the workflow still runs what GitLab ran. */
function problems(text: string, row: Row): string[] {
  const out: string[] = [];
  let doc: Doc;
  try { doc = obj(parse(text)); } catch { return ["not valid YAML"]; }
  if (/continue-on-error/.test(text)) out.push("continue-on-error appears in the file");
  // $AS_NODE and the step shell decide what the heredoc runs: a changed value turns every pinned step into a no-op that exits 0.
  if (Object.keys(doc).sort().join() !== "concurrency,defaults,env,jobs,name,on,permissions") out.push(`top-level keys are [${Object.keys(doc).sort().join(", ")}]`);
  if (JSON.stringify(doc.env) !== JSON.stringify({ AS_NODE })) out.push("the workflow env is not exactly AS_NODE");
  if (JSON.stringify(doc.defaults) !== JSON.stringify({ run: { shell: "bash" } })) out.push("the workflow defaults are not exactly run.shell bash");
  if (JSON.stringify(doc.concurrency) !== JSON.stringify({ group: `${row.job}-${"$"}{{ github.ref }}`, "cancel-in-progress": false })) out.push("the concurrency is not the reviewed group");
  const triggers = obj(doc.on);
  const expected = row.cron === null ? ["workflow_dispatch"] : ["schedule", "workflow_dispatch"];
  if (Object.keys(triggers).sort().join() !== expected.join()) out.push(`triggers are [${Object.keys(triggers).sort().join(", ")}], expected [${expected.join(", ")}]`);
  if (row.cron !== null) {
    const schedule = Array.isArray(triggers.schedule) ? triggers.schedule : [];
    if (schedule.length !== 1 || obj(schedule[0]).cron !== row.cron) out.push(`schedule is not the single cron ${row.cron}`);
  }
  if (JSON.stringify(doc.permissions) !== JSON.stringify({ contents: "read" })) out.push("permissions are not exactly contents: read");
  const jobs = obj(doc.jobs);
  if (Object.keys(jobs).join() !== row.job) { out.push(`jobs are [${Object.keys(jobs).join(", ")}], expected [${row.job}]`); return out; }
  const job = obj(jobs[row.job]);
  if (Object.keys(job).sort().join() !== "container,runs-on,steps,timeout-minutes") out.push(`job keys are [${Object.keys(job).sort().join(", ")}]`);
  if (job["runs-on"] !== "ubuntu-24.04") out.push("the job does not run on ubuntu-24.04");
  if ("if" in job) out.push("the job carries an if");
  if (job["timeout-minutes"] !== row.timeout) out.push(`timeout-minutes is not ${row.timeout}`);
  if (JSON.stringify(job.container) !== JSON.stringify({ image: "node:24.19.0-bookworm", options: row.containerOptions ?? "--init" })) out.push("the container is not exactly the pinned node image with its reviewed options");
  const steps = Array.isArray(job.steps) ? job.steps.map(obj) : [];
  if (steps.length !== (row.upload ? 4 : 3)) { out.push(`the job has ${steps.length} steps, expected ${row.upload ? 4 : 3}`); return out; }
  steps.forEach((step, i) => { if (i !== 2 && "env" in step) out.push(`step ${i + 1} carries env`); });
  if (canonical(steps[0]) !== canonical(CHECKOUT_STEP)) out.push(`step 1 is not exactly ${canonical(CHECKOUT_STEP)}`);
  if (steps[1]?.uses !== "./.github/actions/prepare") out.push("step 2 is not the prepare action");
  const run = steps[2] ?? {};
  if (run.name !== row.step) out.push(`step 3 is not "${row.step}"`);
  for (const key of Object.keys(run)) if (!["name", "run", ...(row.env ? ["env"] : [])].includes(key)) out.push(`the command step carries ${key}`);
  if (row.env && JSON.stringify(run.env) !== JSON.stringify(row.env)) out.push(`the command step env is not exactly ${JSON.stringify(row.env)}`);
  const lines = typeof run.run === "string" ? run.run.trimEnd().split("\n") : [];
  if (lines[0] !== WRAPPER) out.push("the command does not start with the $AS_NODE bash -euo pipefail heredoc");
  if (lines[lines.length - 1] !== END) out.push("the heredoc does not end the step");
  const body = lines.slice(1, -1);
  if (body.join("\n") !== row.body.join("\n")) out.push(`the heredoc body differs from the reviewed one: [${body.join(" / ")}]`);
  if (row.upload) {
    const up = steps[3] ?? {};
    const withs = obj(up.with);
    if (typeof up.uses !== "string" || !up.uses.startsWith(UPLOAD)) out.push("step 4 is not the pinned upload-artifact");
    if (up.if !== "always()") out.push("the artifact upload does not run always()");
    if (withs.name !== row.upload.name) out.push(`the artifact is not named ${row.upload.name}`);
    if (typeof withs.path !== "string" || withs.path !== row.upload.path) out.push(`the artifact path is not ${JSON.stringify(row.upload.path)}`);
    const wanted = { uses: UPLOAD, if: "always()", with: { name: row.upload.name, path: row.upload.path, "retention-days": row.upload.retention, "if-no-files-found": "ignore" } };
    if (canonical(up) !== canonical(wanted)) out.push(`step 4 is not exactly ${canonical(wanted)}`);
  }
  return out;
}

describe("the six workflows moved from GitLab (GitLab #2852)", () => {
  it("lists every moved workflow once, and no other workflow file is a row", () => {
    expect(ROWS.map((r) => r.file).sort()).toEqual(["coverage-light.yml", "freshness.yml", "osv-staleness.yml", "semantic-freshness.yml", "semgrep-fixture-drift.yml", "site-smoke.yml"]);
  });

  it.each(ROWS.map((r) => [r.file, r] as const))("%s runs exactly the reviewed body, wrapper, triggers and artifact", (_file, row) => {
    expect(problems(read(row.file), row)).toEqual([]);
  });

  describe("planted defects are named", () => {
    const plant = (row: Row, from: string, to: string): string => {
      const text = read(row.file);
      expect(text.split(from).length, `${from} occurs once in ${row.file}`).toBe(2);
      return text.replace(from, () => to);
    };
    const byFile = (file: string): Row => ROWS.find((r) => r.file === file) as Row;

    it("a gate stripped from coverage-light", () => {
      const row = byFile("coverage-light.yml");
      const text = plant(row, "          gate coverage-ratchet bash -c \"$with_receipt\" _ coverage-ratchet tools/harvey-tsx src/cli/coverage-ratchet.ts check --consumer light\n", "");
      expect(problems(text, row).join("\n")).toContain("heredoc body differs");
    });

    it("gates_verdict stripped from coverage-light and from semantic-freshness", () => {
      for (const [file, line] of [
        ["coverage-light.yml", "          gates_verdict coverage-run coverage-receipt coverage-ratchet coverage-seeded-regression coverage-seeded-denominator-deletion\n"],
        ["semantic-freshness.yml", "          gates_verdict semantic-freshness semantic-freshness-future-clock\n"],
      ] as const) {
        const row = byFile(file);
        expect(problems(plant(row, line, ""), row).join("\n"), file).toContain("heredoc body differs");
      }
    });

    it("the semantic-freshness gate replaced by a command that always passes", () => {
      const row = byFile("semantic-freshness.yml");
      expect(problems(plant(row, "gate semantic-freshness pnpm validate:semantic-freshness", "gate semantic-freshness true"), row).join("\n")).toContain("heredoc body differs");
    });

    it("the drift command dropped from semgrep-fixture-drift", () => {
      const row = byFile("semgrep-fixture-drift.yml");
      expect(problems(plant(row, "          pnpm semgrep-fixture-drift\n", ""), row).join("\n")).toContain("heredoc body differs");
    });

    it("the coverage/ artifact narrowed", () => {
      const row = byFile("coverage-light.yml");
      expect(problems(plant(row, "path: coverage/\n", "path: coverage/light/\n"), row).join("\n")).toContain("the artifact path is not");
    });

    it("the freshness logs artifact narrowed to one log", () => {
      const row = byFile("freshness.yml");
      expect(problems(plant(row, "            runtime-feed-staleness.log\n", ""), row).join("\n")).toContain("the artifact path is not");
    });

    it("the osv-staleness artifact path changed", () => {
      const row = byFile("osv-staleness.yml");
      expect(problems(plant(row, "path: osv-staleness.log\n", "path: other.log\n"), row).join("\n")).toContain("the artifact path is not");
    });

    it("freshness allowed to fail", () => {
      const row = byFile("freshness.yml");
      const text = plant(row, "      - name: Advisory and runtime feed freshness\n", "      - name: Advisory and runtime feed freshness\n        continue-on-error: true\n");
      expect(problems(text, row).join("\n")).toContain("continue-on-error");
    });

    it("a step made conditional, and a job made conditional", () => {
      const row = byFile("coverage-light.yml");
      expect(problems(plant(row, "      - name: Light-suite coverage and ratchet\n", "      - name: Light-suite coverage and ratchet\n        if: false\n"), row).join("\n")).toContain("the command step carries if");
      expect(problems(plant(row, "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    if: false\n"), row).join("\n")).toContain("the job carries an if");
    });

    it("freshness left without its schedule, and a schedule on a dispatch-only workflow", () => {
      const fresh = byFile("freshness.yml");
      expect(problems(plant(fresh, '  schedule:\n    - cron: "23 5 * * *"\n', ""), fresh).join("\n")).toContain("triggers are");
      const manual = byFile("site-smoke.yml");
      expect(problems(plant(manual, "on:\n  workflow_dispatch:\n", 'on:\n  schedule:\n    - cron: "0 3 * * *"\n  workflow_dispatch:\n'), manual).join("\n")).toContain("triggers are");
    });

    it("AS_NODE set to a no-op in the workflow env, and again in the job env", () => {
      const row = byFile("coverage-light.yml");
      const noop = plant(row, "env:\n  AS_NODE: env -u", 'env:\n  AS_NODE: "true" # env -u');
      expect(problems(noop, row).join("\n")).toContain("the workflow env is not exactly AS_NODE");
      const job = plant(row, "    timeout-minutes: 60\n", '    timeout-minutes: 60\n    env:\n      AS_NODE: "true"\n');
      expect(problems(job, row).join("\n")).toContain("job keys are");
    });

    it("a no-op default shell at workflow level and at job level", () => {
      const row = byFile("freshness.yml");
      expect(problems(plant(row, "    shell: bash\n", '    shell: "true {0}"\n'), row).join("\n")).toContain("the workflow defaults are not exactly");
      const job = plant(row, "    timeout-minutes: 30\n", '    timeout-minutes: 30\n    defaults:\n      run:\n        shell: "true {0}"\n');
      expect(problems(job, row).join("\n")).toContain("job keys are");
    });

    it("a container cap dropped from coverage-light (GitLab #3296)", () => {
      const row = byFile("coverage-light.yml");
      for (const limit of ["--memory=14g", "--memory-swap=14g", "--pids-limit=8192"]) {
        expect(problems(plant(row, ` ${limit}`, ""), row).join("\n"), limit).toContain("the container is not exactly the pinned node image with its reviewed options");
      }
    });

    it("a changed cron minute", () => {
      const row = byFile("coverage-light.yml");
      expect(problems(plant(row, '"41 4 * * 3"', '"41 4 * * 4"'), row).join("\n")).toContain("schedule is not the single cron");
    });

    it("the wrapper's flags weakened", () => {
      const row = byFile("site-smoke.yml");
      expect(problems(plant(row, "bash -euo pipefail <<", "bash -e <<"), row).join("\n")).toContain("does not start with the $AS_NODE");
    });

    it("an emptied site-smoke body", () => {
      const row = byFile("site-smoke.yml");
      expect(problems(plant(row, "          pnpm site-smoke\n", ""), row).join("\n")).toContain("heredoc body differs");
    });

    it("a trailing || true on a command", () => {
      const row = byFile("semgrep-fixture-drift.yml");
      expect(problems(plant(row, "          pnpm semgrep-fixture-drift\n", "          pnpm semgrep-fixture-drift || true\n"), row).join("\n")).toContain("heredoc body differs");
    });

    it("any one body line removed, from every workflow in turn", () => {
      for (const row of ROWS) {
        const text = read(row.file);
        for (const line of row.body) {
          const without = text.replace(`          ${line}\n`, () => "");
          expect(without, `${row.file}: ${line}`).not.toBe(text);
          expect(problems(without, row).length, `${row.file}: dropping "${line}"`).toBeGreaterThan(0);
        }
      }
    });

    describe("the advisory token stays on the two command steps (GitLab #2863)", () => {
      const TOKEN_ENV = "        env:\n          HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n";
      const withoutToken = (file: string): string => plant(byFile(file), TOKEN_ENV, "");

      it("the token on a third workflow's command step", () => {
        const row = byFile("site-smoke.yml");
        expect(problems(plant(row, "      - name: Production smoke\n", `      - name: Production smoke\n${TOKEN_ENV}`), row).join("\n")).toContain("the command step carries env");
      });

      it("the token dropped from either advisory step", () => {
        for (const file of ["freshness.yml", "osv-staleness.yml"]) {
          expect(problems(withoutToken(file), byFile(file)).join("\n"), file).toContain("the command step env is not exactly");
        }
      });

      it("a second variable beside the token, and the token read from a secret instead", () => {
        const fresh = byFile("freshness.yml");
        expect(problems(plant(fresh, TOKEN_ENV, `${TOKEN_ENV}          EXTRA: x\n`), fresh).join("\n")).toContain("the command step env is not exactly");
        const osv = byFile("osv-staleness.yml");
        expect(problems(plant(osv, "${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}"), osv).join("\n")).toContain("the command step env is not exactly");
      });

      it("the token moved to the workflow env, to the job env, and onto the install step", () => {
        const row = byFile("freshness.yml");
        const workflow = withoutToken("freshness.yml").replace("env:\n  AS_NODE:", "env:\n  HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n  AS_NODE:");
        expect(problems(workflow, row).join("\n")).toContain("the workflow env is not exactly AS_NODE");
        const job = withoutToken("freshness.yml").replace("    timeout-minutes: 30\n", "    timeout-minutes: 30\n    env:\n      HARVEY_GITHUB_ADVISORY_TOKEN: ${{ github.token }}\n");
        expect(problems(job, row).join("\n")).toContain("job keys are");
        const install = plant(row, "      - uses: ./.github/actions/prepare\n", `      - uses: ./.github/actions/prepare\n${TOKEN_ENV}`);
        expect(problems(install, row).join("\n")).toContain("step 2 carries env");
      });

      it("the token interpolated into the osv-staleness script", () => {
        const row = byFile("osv-staleness.yml");
        const text = plant(row, "set -o pipefail; tools/harvey-tsx", "set -o pipefail; HARVEY_GITHUB_ADVISORY_TOKEN=${{ github.token }} tools/harvey-tsx");
        expect(problems(text, row).join("\n")).toContain("heredoc body differs");
      });

      it("the runtime-feed check handed the token", () => {
        const row = byFile("freshness.yml");
        expect(problems(plant(row, "env -u HARVEY_GITHUB_ADVISORY_TOKEN tools/harvey-tsx", "tools/harvey-tsx"), row).join("\n")).toContain("heredoc body differs");
      });
    });

    describe("the checkout keeps no credential, and the upload step is pinned whole (81-R1-1)", () => {
      const ROW_FILES = ["coverage-light.yml", "freshness.yml", "osv-staleness.yml", "semantic-freshness.yml", "semgrep-fixture-drift.yml", "site-smoke.yml"];

      it("persist-credentials flipped to true, in every workflow in turn", () => {
        for (const file of ROW_FILES) {
          const row = byFile(file);
          expect(problems(plant(row, "persist-credentials: false", "persist-credentials: true"), row).join("\n"), file).toContain("step 1 is not exactly");
        }
      });

      it("the persist-credentials line removed, in every workflow in turn", () => {
        for (const file of ROW_FILES) {
          const row = byFile(file);
          expect(problems(plant(row, "          persist-credentials: false\n", ""), row).join("\n"), file).toContain("step 1 is not exactly");
        }
      });

      it("a token handed to checkout, and the checkout made conditional", () => {
        const row = byFile("site-smoke.yml");
        expect(problems(plant(row, "          persist-credentials: false\n", "          persist-credentials: false\n          token: ${{ github.token }}\n"), row).join("\n")).toContain("step 1 is not exactly");
        expect(problems(plant(row, "      - uses: actions/checkout@", "      - if: false\n        uses: actions/checkout@"), row).join("\n")).toContain("step 1 is not exactly");
      });

      it("the upload's retention, missing-file policy and an added input", () => {
        const fresh = byFile("freshness.yml");
        expect(problems(plant(fresh, "retention-days: 30", "retention-days: 90"), fresh).join("\n")).toContain("step 4 is not exactly");
        const osv = byFile("osv-staleness.yml");
        expect(problems(plant(osv, "if-no-files-found: ignore", "if-no-files-found: warn"), osv).join("\n")).toContain("step 4 is not exactly");
        const cov = byFile("coverage-light.yml");
        expect(problems(plant(cov, "          if-no-files-found: ignore\n", "          if-no-files-found: ignore\n          include-hidden-files: true\n"), cov).join("\n")).toContain("step 4 is not exactly");
      });
    });

    it("each file is refused under every other row, so a row cannot pass another workflow's text", () => {
      for (const row of ROWS) {
        for (const other of ROWS) {
          if (other.file === row.file) continue;
          expect(problems(read(other.file), row).length, `${other.file} under the ${row.file} row`).toBeGreaterThan(0);
        }
      }
    });
  });
});

// GitLab#2944: run the real coverage-light step body against stand-in pnpm and harvey-tsx, with and without a receipt.
describe("coverage-light with and without a receipt (GitLab#2944)", () => {
  const ROOT = join(import.meta.dirname, "..");
  // Stand-ins that behave as the real commands do on the points the body depends on: the receipt step writes the file
  // only when the run left something to read, and check exits 2 without a receipt (src/cli/coverage-ratchet.ts) and 1
  // under a seed.
  const TSX = [
    "#!/bin/bash",
    'echo "$*" >> "$STUB_LOG"',
    'case "$*" in',
    '  *"receipt --consumer"*) [ "$FAKE_RECEIPT" = 1 ] || exit 2; mkdir -p coverage/light; echo "{}" > coverage/light/receipt.json ;;',
    '  *"check --consumer"*) [ -f coverage/light/receipt.json ] || { echo "coverage ratchet: NOT EVALUATED: no light receipt"; exit 2; }; case "$*" in *--seed*) exit 1 ;; esac ;;',
    "esac",
    "",
  ].join("\n");

  function runBody(text: string, receipt: boolean): { status: number | null; out: string; log: string } {
    const dir = mkdtempSync(join(tmpdir(), "coverage-light-"));
    try {
      mkdirSync(join(dir, "bin"));
      mkdirSync(join(dir, "tools"));
      mkdirSync(join(dir, "ci", "gitlab"), { recursive: true });
      for (const f of ["independent-gates.sh", "expect-failure.sh"]) copyFileSync(join(ROOT, "ci", "gitlab", f), join(dir, "ci", "gitlab", f));
      writeFileSync(join(dir, "bin", "pnpm"), receipt ? "#!/bin/bash\nexit 0\n" : "#!/bin/bash\nexit 1\n");
      writeFileSync(join(dir, "tools", "harvey-tsx"), TSX);
      writeFileSync(join(dir, "coverage.baseline.json"), "{}");
      for (const f of [join(dir, "bin", "pnpm"), join(dir, "tools", "harvey-tsx"), join(dir, "ci", "gitlab", "expect-failure.sh")]) chmodSync(f, 0o755);
      const steps = (parse(text) as { jobs: { "coverage-light": { steps: { run?: string }[] } } }).jobs["coverage-light"].steps;
      const lines = (steps[2]?.run ?? "").trimEnd().split("\n");
      writeFileSync(join(dir, "body.sh"), `${lines.slice(1, -1).join("\n")}\n`);
      const log = join(dir, "calls.log");
      writeFileSync(log, "");
      const r = spawnSync("bash", ["--noprofile", "--norc", "-euo", "pipefail", join(dir, "body.sh")], {
        cwd: dir,
        encoding: "utf8",
        env: { PATH: `${join(dir, "bin")}:/usr/bin:/bin`, HOME: dir, STUB_LOG: log, FAKE_RECEIPT: receipt ? "1" : "0" },
      });
      return { status: r.status, out: `${r.stdout}${r.stderr}`, log: readFileSync(log, "utf8") };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const current = read("coverage-light.yml");

  it("a healthy run is unchanged: the ratchet runs and both seeded controls fire", () => {
    const r = runBody(current, true);
    expect(r.status, r.out).toBe(0);
    expect(r.out).not.toContain("NOT EVALUATED");
    expect(r.out).toContain("Negative control fired as required: seeded coverage threshold regression");
    expect(r.out).toContain("Negative control fired as required: seeded coverage denominator deletion");
    expect(r.log).toContain("check --consumer light --seed regression");
    expect(r.out).toContain("GATES PASSED: all 5 independent gate(s)");
  });

  it("a failed run leaves no receipt: the three gates say NOT EVALUATED, fail with exit 4, run no check, and no row reads PASS", () => {
    const r = runBody(current, false);
    expect(r.status, r.out).toBe(1);
    for (const id of ["coverage-ratchet", "coverage-seeded-regression", "coverage-seeded-denominator-deletion"]) {
      expect(r.out).toContain(`${id}: NOT EVALUATED (exit 4)`);
      expect(r.out).toContain(`GATE ${id}: FAIL (exit 4)`);
      expect(r.out).toContain(`| ${id} | FAIL | 4 |`);
    }
    expect(r.out).not.toMatch(/\| PASS \|/);
    expect(r.out).not.toContain("failed with exit");
    expect(r.log).not.toContain("check --consumer");
    expect(r.out).toContain("GATES FAILED: coverage-run coverage-receipt coverage-ratchet coverage-seeded-regression coverage-seeded-denominator-deletion");
  });

  it("the body before GitLab#2944 printed the control failures this change removes", () => {
    const before = current.replace(/with_receipt=.*\n/, "").replace(/bash -c "\$with_receipt" _ \S+ /g, "");
    expect(runBody(before, false).out).toContain("Negative control failed with exit 2, not the expected 1");
  });
});
