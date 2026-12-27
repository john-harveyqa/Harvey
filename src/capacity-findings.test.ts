import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RecordedPass } from "./audit-pass-artifact.js";
import { writeCapacityArtifacts } from "./capacity-artifact.js";
import { collectCapacityEvidence } from "./capacity-evidence.js";
import {
  CAPACITY_UNAVAILABLE_ID,
  CapacityEvidenceRejected,
  capacityEvidenceFindings,
  capacityPassFromEvidence,
  capacityPassFromRefusedContract,
  capacityTierNote,
  capacityTierState,
  capacityUnavailableFinding,
  overBudgetValue,
  parseCapacityEvidence,
  readCapacityEvidenceDirectory,
} from "./capacity-findings.js";
import { capacityFixtureContract, startCapacityFixture } from "./cli/capacity-fixture-test-support.js";
import { conservationLedger } from "./conservation-ledger.js";
import { validateFindings } from "./findings.js";
import { redactSecrets, routeCredentialSecrets } from "./secret-redact.js";

// GitLab #1151. What these hold: a capacity verdict reaches the report as the producer wrote it or
// not at all. A reader that took a document it only half understood, or a converter that let one row
// fall out, would put a capacity section in front of a client that says less than the run measured
// and looks complete.
const FIXTURES = fileURLToPath(new URL("./__fixtures__/capacity-evidence/", import.meta.url));
const ACCEPTED = join(FIXTURES, "accepted-v1");

const scratch: string[] = [];
afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A private copy of the accepted fixture, with `evidence.json` rewritten by `change`. */
function copyOfAccepted(change?: (document: Record<string, unknown>) => unknown): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-findings-"));
  scratch.push(dir);
  cpSync(ACCEPTED, dir, { recursive: true });
  if (change !== undefined) {
    const document = JSON.parse(readFileSync(join(dir, "evidence.json"), "utf8")) as Record<string, unknown>;
    writeFileSync(join(dir, "evidence.json"), JSON.stringify(change(document) ?? document));
  }
  return dir;
}

const rejection = (read: () => unknown): string => {
  try {
    read();
  } catch (error) {
    if (error instanceof CapacityEvidenceRejected) return error.message;
    throw error;
  }
  return "(accepted)";
};

describe("the capacity evidence reader accepts one schema version and refuses the rest", () => {
  it("accepts the committed version 1 family and binds it to its raw files", () => {
    const { document, evidenceSha256 } = readCapacityEvidenceDirectory(ACCEPTED);
    expect(document.counts).toEqual({ withinBudget: 11, overBudget: 1, notAssessed: 8 });
    expect(document.verdicts).toHaveLength(20);
    expect(document.notAssessed.map((record) => record.subject)).toEqual(["connection pool", "query plans"]);
    expect(evidenceSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it.each([
    ["rejected-next-version", /schema version "harvey-capacity-evidence\/2"; this reader accepts harvey-capacity-evidence\/1 only/],
    ["rejected-no-version", /states no schema version/],
    ["rejected-unknown-field", /carries field\(s\) this reader does not know: dataSeed/],
  ])("refuses the committed %s fixture, naming why", (name, why) => {
    expect(rejection(() => readCapacityEvidenceDirectory(join(FIXTURES, name)))).toMatch(why);
  });

  // The drift control. The fixture is what a version 1 producer wrote on the day it was committed;
  // the producer in this tree must still write that shape. A field added, removed or renamed without
  // a new version makes the two disagree here, before a reader in the field meets it.
  it("holds the producer in this tree to the committed version 1 shape", async () => {
    const fixture = await startCapacityFixture({ ordersQueries: 5, pool: "absent" });
    const out = mkdtempSync(join(tmpdir(), "harvey-capacity-findings-live-"));
    scratch.push(out);
    try {
      const evidence = await collectCapacityEvidence(capacityFixtureContract(fixture.origin), { openSqlSession: async () => { throw new Error("this contract allowlists no hot query"); } });
      writeCapacityArtifacts(out, evidence.raw, evidence.normalized);
    } finally {
      await fixture.close();
    }
    const shape = (dir: string): unknown => {
      const document = JSON.parse(readFileSync(join(dir, "evidence.json"), "utf8")) as { verdicts: object[]; notAssessed: object[]; artifacts: { name: string }[]; counts: object };
      return {
        fields: Object.keys(document),
        verdictFields: Object.keys(document.verdicts[0]!),
        recordFields: Object.keys(document.notAssessed[0]!),
        countFields: Object.keys(document.counts),
        rawFiles: document.artifacts.map((artifact) => artifact.name),
      };
    };
    expect(shape(out)).toEqual(shape(ACCEPTED));
    // And the live family is accepted whole, with the same rows the committed one has.
    const live = readCapacityEvidenceDirectory(out).document;
    const committed = readCapacityEvidenceDirectory(ACCEPTED).document;
    expect(live.verdicts.map((row) => `${row.subject}|${row.metric}|${row.verdict}`)).toEqual(committed.verdicts.map((row) => `${row.subject}|${row.metric}|${row.verdict}`));
  });

  it("refuses a raw file that is not the one evidence.json records", () => {
    const dir = copyOfAccepted();
    writeFileSync(join(dir, "samples.json"), `${readFileSync(join(dir, "samples.json"), "utf8")} `);
    expect(rejection(() => readCapacityEvidenceDirectory(dir))).toMatch(/samples\.json is not the file evidence\.json records/);
  });

  it("refuses a family with a raw file missing, and an evidence.json cut short", () => {
    const missing = copyOfAccepted();
    rmSync(join(missing, "pool.json"));
    expect(rejection(() => readCapacityEvidenceDirectory(missing))).toMatch(/pool\.json could not be read from the evidence directory \(ENOENT\)/);

    const cut = copyOfAccepted();
    writeFileSync(join(cut, "evidence.json"), readFileSync(join(cut, "evidence.json"), "utf8").slice(0, 400));
    expect(rejection(() => readCapacityEvidenceDirectory(cut))).toMatch(/not valid JSON/);
    expect(rejection(() => readCapacityEvidenceDirectory(join(cut, "no-such-directory")))).toMatch(/evidence\.json could not be read/);
  });

  // A raw file linked to a device was read whole before its size was checked, until memory ran out.
  it("refuses a raw file that is not a regular file before reading it", () => {
    const device = copyOfAccepted();
    rmSync(join(device, "samples.json"));
    symlinkSync("/dev/zero", join(device, "samples.json"));
    expect(rejection(() => readCapacityEvidenceDirectory(device))).toBe("samples.json is not a regular file");

    const directory = copyOfAccepted();
    rmSync(join(directory, "pool.json"));
    mkdirSync(join(directory, "pool.json"));
    expect(rejection(() => readCapacityEvidenceDirectory(directory))).toBe("pool.json is not a regular file");
  });

  it("refuses counts that disagree with the rows, an empty table, and a verdict without its numbers", () => {
    const accepted = JSON.parse(readFileSync(join(ACCEPTED, "evidence.json"), "utf8")) as Record<string, unknown> & { verdicts: Record<string, unknown>[]; counts: Record<string, number> };
    const withVerdicts = (verdicts: unknown[]): unknown => ({ ...accepted, verdicts });
    expect(rejection(() => parseCapacityEvidence({ ...accepted, counts: { ...accepted.counts, withinBudget: 12 } }))).toMatch(/counts\.withinBudget is 12 and the verdict table holds 11 within-budget row/);
    // One row removed and the counts left alone: the shape a document takes when something upstream drops a row.
    expect(rejection(() => parseCapacityEvidence(withVerdicts(accepted.verdicts.slice(1))))).toMatch(/counts\.notAssessed is 8 and the verdict table holds 7/);
    expect(rejection(() => parseCapacityEvidence({ ...accepted, verdicts: [], counts: { withinBudget: 0, overBudget: 0, notAssessed: 0 } }))).toMatch(/verdict table is empty, so nothing was examined/);
    const within = accepted.verdicts.findIndex((row) => row.verdict === "within-budget");
    expect(rejection(() => parseCapacityEvidence(withVerdicts(accepted.verdicts.map((row, index) => (index === within ? { ...row, budget: null } : row)))))).toMatch(/is within-budget without an observed value, a budget/);
    const unassessed = accepted.verdicts.findIndex((row) => row.verdict === "not-assessed");
    expect(rejection(() => parseCapacityEvidence(withVerdicts(accepted.verdicts.map((row, index) => (index === unassessed ? { ...row, reason: null } : row)))))).toMatch(/is not assessed and gives no reason/);
    expect(rejection(() => parseCapacityEvidence(withVerdicts(accepted.verdicts.map((row, index) => (index === 0 ? { ...row, note: "x" } : row)))))).toMatch(/verdicts\[0\] carries field\(s\) this reader does not know: note/);
  });

  // 294-S1-1: a refusal that quotes a value of the document is the M7CAP-00 reason a client reads.
  it("hides a route credential the refusal quotes from the document", () => {
    const SIGNATURE = "madeUpSignatureValue4242";
    const dir = copyOfAccepted((document) => ({ ...document, artifacts: [...(document.artifacts as unknown[]).slice(1), { name: `/orders?sig=${SIGNATURE}`, bytes: 1, sha256: "a".repeat(64) }] }));
    const reason = rejection(() => readCapacityEvidenceDirectory(dir));
    // GitLab #2127: a credential-named pair is hidden whole.
    expect(reason).toMatch(/^artifacts names .*\/orders\?\[REDACTED\]/);
    const pass = capacityPassFromEvidence(dir, "/audited", new Date());
    expect(pass.measured).toBe(false);
    expect(JSON.stringify(pass.artifact)).not.toContain(SIGNATURE);
  });
});

describe("every verdict row and not-assessed record has exactly one place in the report", () => {
  const converted = () => {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(ACCEPTED);
    return { document, evidenceSha256, ...capacityEvidenceFindings(document, evidenceSha256, secrets) };
  };

  it("reads each text of the document through redactTerminalText (GitLab #3614)", () => {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const body = "Zk4nBy6cQx7vLm2pRt9wAbCd";
    const reasonOf = (reason: string): string => JSON.stringify(capacityEvidenceFindings({ ...document, notAssessed: document.notAssessed.map((record) => ({ ...record, reason })) }, evidenceSha256, secrets).findings);
    const planted = reasonOf(`the pool answered word\u0007${["glpat", body].join("-")} and stopped`);
    expect(planted).toContain("the pool answered ");
    expect(planted).not.toContain(body);
    expect(reasonOf("the pool\u0007 answered nothing")).toEqual(reasonOf("the pool answered nothing"));
  });

  it("converts a document of many rows that hold controls with work proportional to the rows (GitLab #3614)", () => {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const value = ["Zk4nBy6cQx7v", "Lm2pRt9wAbCd"].join("");
    const kept = Uint8Array;
    let bytes = 0;
    vi.stubGlobal("Uint8Array", new Proxy(kept, { construct: (target, args: unknown[]) => {
      if (typeof args[0] === "number") bytes += args[0];
      return Reflect.construct(target, args) as object;
    } }));
    const marksOf = (count: number): number => {
      bytes = 0;
      const notAssessed = Array.from({ length: count }, (_, i) => ({ ...document.notAssessed[0]!, subject: `pool ${i}`, reason: `row ${i} says password\u001b[31mpassword: "${value}" done` }));
      const text = JSON.stringify(capacityEvidenceFindings({ ...document, notAssessed }, evidenceSha256, secrets).findings);
      expect(text).toContain(`row ${count - 1} says`);
      expect(text).not.toContain(value);
      return bytes;
    };
    try {
      expect(marksOf(400) / marksOf(100)).toBeLessThan(6);
    } finally {
      vi.unstubAllGlobals();
    }
    marksOf(1_600);
  });

  // GitLab #2127: the route in a verdict subject reaches the title, location, evidence and scope rows. A credential in
  // its path is hidden; an ordinary query stays readable, and every other pair is hidden whole (review 317-R1-1/S1-1,
  // round 1). Made-up values; each row fails with the route reading reverted to the URL reading or to round 1's.
  it.each([
    ["/reset/MadeUpPathTok0012", "/reset/[REDACTED]", "MadeUpPathTok0012"],
    ["/invite/Zq9inviteCode77/accept", "/invite/[REDACTED]/accept", "Zq9inviteCode77"],
    ["/u:MadeUpUserPass11@x/orders", "/[REDACTED]@x/orders", "MadeUpUserPass11"],
    ["/u:Pw12@x/orders", "/[REDACTED]x/orders", "u:Pw12@"],
    // 337-S1-1: a short code with no name is hidden where the address carries it, its mark with it. Built from parts.
    ["/join?" + ["Ab", "3dE"].join(""), "/join[REDACTED]", ["Ab", "3dE"].join("")],
    ["/join?page=2&" + ["Qx", "7kP2"].join(""), "/join?page=2[REDACTED]", ["Qx", "7kP2"].join("")],
    ["/join#" + ["Zt", "4mR"].join(""), "/join[REDACTED]", ["Zt", "4mR"].join("")],
    ["/join?" + ["739", "164"].join(""), "/join[REDACTED]", ["739", "164"].join("")],
    ["/orders?page=2", "/orders?page=2", undefined],
    ["/orders?sort=asc&q=shoes", "/orders?sort=asc&q=shoes", undefined],
    // The narrowing #2127 asks for: a plain number under a name that names no credential prints.
    ["/orders?ref=482913", "/orders?ref=482913", undefined],
    ["/orders?page=2&access_token=MadeUpTok123456", "/orders?page=2&[REDACTED]", "MadeUpTok123456"],
    ["/orders?sig=ab12&page=2", "/orders?[REDACTED]&page=2", "sig=ab12"],
    ["/orders?ref=Zq9x7Kp2Lm4N", "/orders?[REDACTED]", "Zq9x7Kp2Lm4N"],
    // Review 317-R1-1/317-S1-1 (round 1): each printed at round 1, and main hid each.
    ["/orders?passphrase=correct-horse-battery-staple", "/orders?[REDACTED]", "correct-horse-battery-staple"],
    ["/orders?passcode=48213977", "/orders?[REDACTED]", "48213977"],
    ["/orders?otpCode=48213977", "/orders?[REDACTED]", "48213977"],
    ["/orders?pw=Tr0ub4!", "/orders?[REDACTED]", "Tr0ub4!"],
    ["/orders?%70assword=hunter2", "/orders?[REDACTED]", "hunter2"],
    ["/orders?dXNlcjpaOXdYN3ZCM25NNQ==", "/orders?[REDACTED]", "dXNlcjpaOXdYN3ZCM25NNQ"],
    ["/orders?page=2&Zq9wX7vB3nM5kL2p=", "/orders?page=2&[REDACTED]", "Zq9wX7vB3nM5kL2p"],
    ["/orders?t=12345678901234567890", "/orders?[REDACTED]", "12345678901234567890"],
    // Review 317-R2-1 (round 2): one-word credential names printed with round 2's stem rule.
    ["/verify?smscode=482913", "/verify?[REDACTED]", "smscode=482913"],
    ["/orders?onetimepassword=hunter", "/orders?[REDACTED]", "onetimepassword=hunter"],
    ["/orders?userpin=1234", "/orders?[REDACTED]", "userpin=1234"],
    // GitLab #2187: a camelCase step, and a token two segments after the step (Django's reset link), printed on main.
    ["/resetPassword/Zq9x7Kp2Lm4NabC", "/resetPassword/[REDACTED]", "Zq9x7Kp2Lm4NabC"],
    ["/verifyEmail/Zq9x7Kp2Lm4NabC", "/verifyEmail/[REDACTED]", "Zq9x7Kp2Lm4NabC"],
    ["/acceptInvite/Zq9x7Kp2Lm4NabC", "/acceptInvite/[REDACTED]", "Zq9x7Kp2Lm4NabC"],
    ["/reset/MQ/c3x-1a2b3c4d5e6f7a8b9c0d/", "/reset/MQ/[REDACTED]/", "c3x-1a2b3c4d5e6f7a8b9c0d"],
    // Review 322-R1-1/322-S1-1: a step word with a case change inside it, which main read case-insensitively.
    ["/email/unSubscribe/Zq9x7Kp2Lm4NabC", "/email/unSubscribe/[REDACTED]", "Zq9x7Kp2Lm4NabC"],
    ["/API_KEYs/Zq9x7Kp2Lm4NabC", "/API_KEYs/[REDACTED]", "Zq9x7Kp2Lm4NabC"],
    ["/verifyEmail/sent", "/verifyEmail/sent", undefined],
    ["/acceptInvite/12345678", "/acceptInvite/12345678", undefined],
  ])("shows route %s in every finding as %s (GitLab #2127)", (route, shown, secret) => {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const routed = { ...document, verdicts: document.verdicts.map((row) => ({ ...row, subject: row.subject.replace("GET /orders", `GET ${route}`) })) };
    const { findings } = capacityEvidenceFindings(routed, evidenceSha256, secrets);
    const text = JSON.stringify(findings);
    expect(findings.find((finding) => finding.id === "M7CAP-01")!.title).toBe(`GET ${shown} (measure): database queries per request over the contract's budget`);
    expect(text).toContain(`GET ${shown} (measure): p50 response time`);
    if (secret !== undefined) expect(text).not.toContain(secret);
    expect(text).not.toContain("GET /orders[REDACTED]");
  });

  // GitLab#2192: a route ending in a credential word hid Harvey's own next word (`GET /resetPassword [REDACTED]: ...`), which
  // a client reads as "a secret was here". The three routes sit in one document, so each row is read beside the others.
  it.each([
    [["/resetPassword", "/api/token", "/forgotPassword"]],
    [["/forgotPassword", "/resetPassword", "/api/token"]],
  ])("prints Harvey's wording after routes that end in a credential word: %j (GitLab#2192)", (routes) => {
    const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const onRoute = (route: string) => document.verdicts.filter((row) => row.subject.startsWith("GET /orders")).map((row) => ({ ...row, subject: row.subject.replace("GET /orders", `GET ${route}`) }));
    const { findings } = capacityEvidenceFindings({ ...document, verdicts: routes.flatMap(onRoute) }, evidenceSha256, sourceSecrets);
    expect(JSON.stringify(findings)).not.toContain("[REDACTED");
    routes.forEach((route, index) => {
      const over = findings.find((finding) => finding.id === `M7CAP-0${index + 1}`)!;
      expect(over.title).toBe(`GET ${route} (measure): database queries per request over the contract's budget`);
      expect(over.location).toBe(`GET ${route} (measure) at ${document.target.origin}`);
      expect(findings.find((finding) => finding.id === "M7CAP-NA-01")!.evidence).toContain(`GET ${route} (measure): p50 response time (observed 26 ms; no budget stated)`);
      const scope = findings.find((finding) => finding.id === "M7CAP-SCOPE-00")!;
      expect(scope.evidence).toContain(`GET ${route} (measure): p95 response time, observed 27 ms against the contract's 2000 ms`);
      expect(scope.absorbed!.map((entry) => entry.location)).toContain(`GET ${route} (measure)`);
    });
  });

  it("keeps a collector record's provenance tag and a hot query's metric after a credential word (GitLab#2192)", () => {
    const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const over = document.verdicts.find((row) => row.verdict === "over-budget")!;
    const { findings } = capacityEvidenceFindings({
      ...document,
      verdicts: [{ ...over, subject: "hot query user_token", metric: "plan.executionMs" }],
      notAssessed: ["hot query user_token", "hot query reset-password (EXPLAIN ANALYZE)"].map((subject, index) => ({ ...document.notAssessed[1]!, subject, reason: `no plan ${index}` })),
    }, evidenceSha256, sourceSecrets);
    expect(findings[0]!.title).toBe("hot query user_token: executed plan time over the contract's budget");
    expect(findings[1]!.evidence).toContain("hot query user_token: MEASURED: contract.evidence.plans is null");
    // GitLab#3625: the ending the collector writes for a query whose plan was not executed.
    expect(findings[2]!.title).toBe("Capacity collector observed nothing: hot query reset-password (EXPLAIN ANALYZE)");
    expect(findings[2]!.evidence).toContain("hot query reset-password (EXPLAIN ANALYZE): MEASURED: contract.evidence.plans is null");
  });

  it.each(["constructor", "__proto__", "toString", "hasOwnProperty"])("gives a metric named like the built-in property %s the general wording", (metric) => {
    const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const over = document.verdicts.find((row) => row.verdict === "over-budget")!;
    const finding = capacityEvidenceFindings({ ...document, verdicts: [{ ...over, metric }], notAssessed: [] }, evidenceSha256, sourceSecrets).findings[0]!;
    expect(finding.title).toBe(`GET /orders (measure): ${metric} over the contract's budget`);
    expect(finding.impact).toBe("This measurement is outside the budget the engagement contract states for it.");
    expect(finding.evidence).toContain(`observed ${over.observed} against the contract's ${over.budget} (`);
  });

  // Exempting Harvey's wording must not exempt a value the document carries, wherever it sits.
  it("still hides a value next to Harvey's wording, and one Harvey's wording happens to spell (GitLab#2192)", () => {
    const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const over = document.verdicts.find((row) => row.verdict === "over-budget")!;
    const title = (subject: string, metric = over.metric): string => capacityEvidenceFindings({ ...document, verdicts: [{ ...over, subject, metric }], notAssessed: [] }, evidenceSha256, sourceSecrets).findings[0]!.title;
    const value = ["Zq9x7Kp2", "Lm4NabC"].join("");
    // The credential word is in one text of the document and the value in the next.
    expect(title("hot query user_token", value)).toBe("hot query user_token: [REDACTED] over the contract's budget");
    expect(title(`GET /resetPassword/${value} (measure)`)).toBe("GET /resetPassword/[REDACTED] (measure): database queries per request over the contract's budget");
    expect(title("GET /u:database@x/resetPassword (measure)")).toBe("GET /[REDACTED]@x/resetPassword (measure): [REDACTED] queries per request over the contract's budget");
  });

  // GitLab#2192: the reference is redactSecrets over the composed text, which is what printed before the wording was
  // exempted. Each document holds several rows, since a value hidden in one can recur in another.
  it("prints no part of a planted value that redacting the composed text hid, over generated documents (GitLab#2192)", () => {
    const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(ACCEPTED);
    let state = 2192;
    const random = (below: number): number => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return Math.floor((state / 2 ** 32) * below);
    };
    const pick = <T>(from: readonly T[]): T => from[random(from.length)]!;
    const alphabet = [..."ABCDEFGHJKLMNPQRSTUVWXYZ23456789abcdefghijkmnopqrstuvwxyz"];
    const label = ["password", "token", "api_key", "client_secret", "resetPassword"];
    let hiddenByMain = 0;
    let released = 0;
    for (let round = 0; round < 150; round++) {
      const planted: string[] = [];
      const plant = (): string => {
        planted.push(Array.from({ length: pick([9, 14, 24]) }, () => pick(alphabet)).join(""));
        return planted.at(-1)!;
      };
      const route = (): string => pick([
        () => "/resetPassword", () => "/api/token", () => `/reset/${plant()}`, () => `/orders?access_token=${plant()}`,
        () => `/u:${plant()}@x/forgotPassword`, () => `/orders?page=2&${pick(label)}=${plant()}`,
      ])();
      const stated = (): string => pick([
        () => `ended with ${pick(label)}`, () => `${pick(label)}: ${plant()}`, () => `${plant()} was refused, then ${pick(label)}`,
        () => `GET http://u:${plant()}@h.example/a?b=1 at offset 4 ms`, () => `${pick(label)}="open ${plant()}`,
      ])();
      const rows = Array.from({ length: 4 }, () => ({
        subject: pick([() => `GET ${route()} (${pick(["measure", "warmup"])})`, () => `hot query ${pick(label)}`])(),
        metric: pick([() => "queries.maxPerRequest", plant])(),
        observed: 5, budget: 3, budgetSource: pick([() => "contract.evidence.budgets[0]", stated])(), verdict: "over-budget" as const, reason: stated(),
      }));
      const secrets = rows.flatMap((row) => row.subject.split(" ")).flatMap((token) => (token.startsWith("/") ? routeCredentialSecrets(token) : []));
      const { origin } = document.target;
      const { findings } = capacityEvidenceFindings({ ...document, verdicts: rows, notAssessed: [] }, evidenceSha256, sourceSecrets);
      rows.forEach((row, index) => {
        const finding = findings[index]!;
        const name = row.metric === "queries.maxPerRequest" ? "database queries per request" : row.metric;
        for (const [composed, printed] of [
          [`${row.subject}: ${name} over the contract's budget`, finding.title],
          [`${row.subject} at ${origin}`, finding.location],
          [`Over the budget the engagement contract states: observed 5 against the contract's 3 (${row.budgetSource}). ${row.reason}. Capacity evidence ${evidenceSha256.slice(0, 12)}, measured ${document.generatedAt} against ${origin}.`, finding.evidence],
        ] as const) {
          const main = redactSecrets(composed, secrets);
          const phase = / \((?:measure|warmup)\)/;
          if (!phase.test(main) && phase.test(printed)) released++;
          for (const value of planted) {
            for (let at = 0; at + 6 <= value.length; at++) {
              const part = value.slice(at, at + 6);
              if (!composed.includes(part) || main.includes(part)) continue;
              hiddenByMain++;
              expect(printed, `${part} of a value hidden in: ${main}`).not.toContain(part);
            }
          }
        }
      });
    }
    // Both sides of the comparison were exercised.
    expect(hiddenByMain).toBeGreaterThan(1000);
    expect(released).toBeGreaterThan(50);
  });

  it("raises the over-budget row with the contract's own number and where the contract states it", () => {
    const { findings } = converted();
    const over = findings.filter((finding) => finding.taxonomy === "M7 — Capacity budget exceeded");
    expect(over).toHaveLength(1);
    expect(over[0]).toMatchObject({ id: "M7CAP-01", severity: "Perf", confidence: "Confirmed", category: "Performance", title: "GET /orders (measure): database queries per request over the contract's budget" });
    expect(over[0]!.evidence).toContain("observed 5 against the contract's 3 (contract.evidence.queryCounts.goldenPaths[0].maxQueriesPerRequest)");
    // 5 against a ceiling of 3 is 67% over: the middle band.
    expect(over[0]).toMatchObject({ value: 4, ease: 3, safety: 3 });
  });

  // Operator ruling 2026-11-21: value 3 up to 25% over, 4 up to 100% over, 5 beyond; "over" runs the
  // way the budget does. Each edge row sits exactly on the edge the ruling names.
  it.each([
    ["a ceiling, 12.5% over", "queries.maxPerRequest", 4.5, 4, 3],
    ["a ceiling, exactly 25% over", "queries.maxPerRequest", 5, 4, 3],
    ["a ceiling, 37.5% over", "latency.p95Ms", 5.5, 4, 4],
    ["a ceiling, exactly 100% over", "latency.p95Ms", 8, 4, 4],
    ["a ceiling, 112.5% over", "pool.saturation", 8.5, 4, 5],
    ["any amount past a zero ceiling", "timeouts", 1, 0, 5],
    ["a floor, 11% short of it", "throughputPerSecond", 90, 100, 3],
    ["a floor, exactly 25% over (80 against 100)", "throughputPerSecond", 80, 100, 3],
    ["a floor, just past 25% over", "throughputPerSecond", 79, 100, 4],
    ["a floor, exactly 100% over (half of it)", "throughputPerSecond", 50, 100, 4],
    ["a floor, more than 100% over", "throughputPerSecond", 49, 100, 5],
    ["zero throughput against a floor", "throughputPerSecond", 0, 100, 5],
  ] as const)("values an over-budget row on %s", (_case, metric, observed, budget, value) => {
    expect(overBudgetValue(metric, observed, budget)).toBe(value);
  });

  // 294-R1-3: in binary floating point 0.36 * 1.25 is 0.44999999999999996, so a ratio budget whose
  // exact 25% edge is not representable put that edge in band 4. Each observed value here is parsed
  // from its decimal literal, as evidence.json carries it, never computed in floating point.
  it("puts an exact edge of a two-decimal budget in the lower band, and the next step past it in the upper", () => {
    expect(overBudgetValue("pool.saturation", 0.45, 0.36)).toBe(3);
    const misplaced: string[] = [];
    for (let k = 1; k <= 99; k++) {
      const budget = Number(`${k}e-2`);
      const rows: [string, string, number, 3 | 4 | 5][] = [
        ["pool.saturation", "25% over a ceiling", Number(`${125 * k}e-4`), 3],
        ["pool.saturation", "past 25% over a ceiling", Number(`${125 * k + 1}e-4`), 4],
        ["pool.saturation", "100% over a ceiling", Number(`${2 * k}e-2`), 4],
        ["pool.saturation", "past 100% over a ceiling", Number(`${200 * k + 1}e-4`), 5],
        ["throughputPerSecond", "25% over a floor", Number(`${8 * k}e-3`), 3],
        ["throughputPerSecond", "past 25% over a floor", Number(`${80 * k - 1}e-4`), 4],
        ["throughputPerSecond", "100% over a floor", Number(`${5 * k}e-3`), 4],
        ["throughputPerSecond", "past 100% over a floor", Number(`${50 * k - 1}e-4`), 5],
      ];
      for (const [metric, edge, observed, value] of rows) {
        if (overBudgetValue(metric, observed, budget) !== value) misplaced.push(`${observed} against ${budget} (${edge})`);
      }
    }
    expect(misplaced).toEqual([]);
  });

  it("gives each over-budget finding the value of its own overage", () => {
    const { document, evidenceSha256, secrets } = readCapacityEvidenceDirectory(ACCEPTED);
    const index = document.verdicts.findIndex((row) => row.verdict === "over-budget");
    const at = (observed: number) => capacityEvidenceFindings({ ...document, verdicts: document.verdicts.map((row, i) => (i === index ? { ...row, observed } : row)) }, evidenceSha256, secrets).findings.find((finding) => finding.id === "M7CAP-01")!.value;
    expect([at(3.75), at(6), at(7)]).toEqual([3, 4, 5]);
  });

  it("gives each reason for a missing verdict one disclosure that lists every measurement it covers", () => {
    const { findings } = converted();
    const disclosures = findings.filter((finding) => finding.taxonomy === "M7 — Capacity not assessed");
    expect(disclosures.map((finding) => finding.id)).toEqual(["M7CAP-NA-01", "M7CAP-NA-02", "M7CAP-NA-03", "M7CAP-NA-04"]);
    expect(disclosures.every((finding) => finding.confidence === "N/A")).toBe(true);
    const noBudget = disclosures.find((finding) => finding.evidence.includes("The contract states no budget for this metric."))!;
    // The observed value survives: no budget means no verdict, it does not mean no measurement.
    expect(noBudget.title).toBe("5 capacity measurement(s) carry no verdict");
    expect(noBudget.evidence).toContain("GET /orders (measure): p50 response time (observed 26 ms; no budget stated)");
    expect(noBudget.evidence).toContain("target resources (measure): peak CPU use (observed 1.99479 cores; no budget stated)");
    // A collector's own record keeps what it tried and what would change the answer.
    const pool = disclosures.find((finding) => finding.title === "Capacity collector observed nothing: connection pool")!;
    expect(pool.evidence).toMatch(/23 of 23 sample\(s\) from the connection pool observer could not be read/);
    expect(pool.evidence).toMatch(/MEASURED: GET http:\/\/127\.0\.0\.1:\d+\/__harvey\/pool at offset \d+ ms: HTTP 404\. What would change this: GET /);
    const unread = disclosures.find((finding) => finding.evidence.includes("21 of 21 sample(s) in this phase could not be read"))!;
    expect(unread.evidence).toContain("connection pool (measure): peak connection-pool saturation (nothing observed; budget 0.5)");
  });

  it("lists the within-budget rows on the scope row and declares each of them", () => {
    const { findings } = converted();
    const scope = findings.find((finding) => finding.id === "M7CAP-SCOPE-00")!;
    expect(scope.evidence).toContain("Over budget: 1 (M7CAP-01). Within budget: 11 — GET /fast (measure): p95 response time, observed 19 ms against the contract's 2000 ms (contract.evidence.budgets[0].latencyMs.p95)");
    expect(scope.evidence).toContain("Without a verdict, each reported in its own row: 8 measurement(s) and 2 collector record(s) (M7CAP-NA-01, M7CAP-NA-02, M7CAP-NA-03, M7CAP-NA-04).");
    expect(scope.absorbed).toHaveLength(11);
    // Operator ruling 2026-11-21: a within-budget measurement is named as such in the report's
    // accounting, never borrowed into "suppressed", which reads to a client as something withheld.
    expect(scope.absorbed!.every((entry) => entry.disposition === "within-budget" && entry.reason.startsWith("Within the contract's budget: observed "))).toBe(true);
  });

  it("is a set of findings the report schema admits, and the conservation ledger balances on it", () => {
    const { findings, counts, evidenceSha256 } = converted();
    expect(counts).toEqual({ received: 22, verdictRows: 20, notAssessedRecords: 2, overBudget: 1, withinBudget: 11, notAssessedRows: 8, disclosures: 4 });
    expect(validateFindings({ meta: {}, findings }).errors.filter((error) => !error.startsWith("meta"))).toEqual([]);
    expect(findings.every((finding) => finding.intake?.batch === evidenceSha256 && finding.intake.received === 22)).toBe(true);
    const ledger = conservationLedger(findings, findings);
    // 22 rows and records, plus the scope row, which is the converter's own and carries none of them.
    expect(ledger).toMatchObject({ ok: true, produced: 23, deliveredFromProduced: 6, deduped: 6, suppressed: 0, withinBudget: 11, unaccounted: 0 });
    expect(ledger.rows.find((row) => row.id === "latency.p95Ms@GET /fast (measure)")).toMatchObject({ disposition: "within-budget", reason: expect.stringMatching(/^Within the contract's budget: observed 19 ms against the contract's 2000 ms/) });
  });

  // The dropped-row controls. Each removes one thing after conversion, the way a faulty assembler
  // would, and the ledger names the capacity batch as short.
  it("fails the ledger when a declared row is lost, and when a whole finding is", () => {
    const { findings } = converted();
    const scope = findings.findIndex((finding) => finding.id === "M7CAP-SCOPE-00");
    const lostDeclaration = findings.map((finding, index) => (index === scope ? { ...finding, absorbed: finding.absorbed!.slice(1) } : finding));
    const declaration = conservationLedger(lostDeclaration, lostDeclaration);
    expect(declaration).toMatchObject({ ok: false, unaccounted: 1 });
    expect(declaration.rows.find((row) => row.disposition === "unaccounted")?.id).toMatch(/^capacity-evidence intake [0-9a-f]{64}: 1 of 22 result\(s\) neither emitted nor declared$/);

    // A within-budget declaration moved to a row with no capacity intake receipt is not a
    // measurement anyone recounts, so neither the schema nor the ledger takes it.
    const moved = findings.map((finding, index) => (index === scope ? { ...finding, intake: { ...finding.intake!, producer: "semgrep" } } : finding));
    expect(validateFindings({ meta: {}, findings: moved }).errors).toContainEqual(expect.stringMatching(/absorbed: a within-budget result may be declared only on a finding whose intake receipt names a budget-measuring producer \(capacity-evidence\)/));
    const movedLedger = conservationLedger(moved, moved);
    expect(movedLedger).toMatchObject({ ok: false, withinBudget: 0 });
    // Each of the 11 declarations is LOST by name (the receipt split across two producers fails too).
    expect(movedLedger.rows.filter((row) => row.disposition === "unaccounted" && row.id.includes("@"))).toHaveLength(11);

    const withoutOver = findings.filter((finding) => finding.id !== "M7CAP-01");
    expect(conservationLedger(findings, withoutOver)).toMatchObject({ ok: false, unaccounted: 1 });
    expect(conservationLedger(withoutOver, withoutOver)).toMatchObject({ ok: false, unaccounted: 1 });
  });
});

describe("a capacity tier that was asked for and measured nothing is recorded with its reason", () => {
  const MEASURED_AT = (JSON.parse(readFileSync(join(ACCEPTED, "evidence.json"), "utf8")) as { generatedAt: string }).generatedAt;
  // Recorded an hour after the committed run was measured.
  const NOW = new Date(Date.parse(MEASURED_AT) + 60 * 60 * 1000);
  const DAY = 24 * 60 * 60 * 1000;

  it("dates an accepted pass when it is recorded, and keeps the measurement time on the M7 row", () => {
    const pass = capacityPassFromEvidence(ACCEPTED, "/audited", NOW);
    expect(pass.measured).toBe(true);
    // 294-R1-1: dated like every other pass writer dates its pass, so it never makes the M7 slot look older than its newest pass.
    expect(pass.artifact).toMatchObject({ module: "M7", target: "/audited", pass: "capacity", generatedAt: NOW.toISOString() });
    expect(pass.artifact.summary).toBe(`evidence ${pass.artifact.findings![0]!.intake!.batch.slice(0, 12)} measured ${MEASURED_AT}: 20 measurement(s), 1 over budget, 11 within budget, 8 not assessed`);
    expect(pass.artifact.findings).toHaveLength(6);
    expect(pass.artifact.findings!.every((finding) => finding.evidence.includes(`measured ${MEASURED_AT}`))).toBe(true);
  });

  // GitLab#3551: Date.parse accepts a bracketed remark and control characters beside a date; neither may reach a client.
  it("prints only the parsed measurement time, never the text stored beside it", () => {
    const stored = `${new Date(MEASURED_AT).toUTCString()} (/srv/clients/zq-private\u0007)`;
    const iso = new Date(Date.parse(stored)).toISOString();
    const dir = copyOfAccepted((document) => void (document.generatedAt = stored));

    const pass = capacityPassFromEvidence(dir, "/audited", NOW);
    expect(pass.measured).toBe(true);
    expect(pass.artifact.findings).toHaveLength(6);
    for (const finding of pass.artifact.findings!) expect(finding.evidence).toContain(`measured ${iso} against`);
    expect(pass.artifact.summary).toContain(`measured ${iso}:`);
    const late = capacityPassFromEvidence(dir, "/audited", new Date(Date.parse(iso) + 31 * DAY));
    expect(late.artifact.findings![0]!.evidence).toContain(`evidence.json was measured ${iso}, 31 days before`);
    const early = capacityPassFromEvidence(dir, "/audited", new Date(Date.parse(iso) - 6 * 60 * 1000));
    expect(early.artifact.findings![0]!.evidence).toContain(`evidence.json is dated ${iso}, later than`);
    for (const delivered of [pass, late, early]) {
      const text = `${JSON.stringify(delivered.artifact)}${capacityTierNote([delivered.artifact])}`;
      expect(text).not.toContain("zq-private");
      expect(text).not.toContain("\\u0007");
    }
  });

  // 333-S1-1: a credential written in a part of the file the reader rewrites or drops is still hidden where it stands bare.
  it.each<[string, (document: Record<string, unknown>, url: string) => void]>([
    ["beside the measurement time", (document, url) => void (document.generatedAt = `${new Date(MEASURED_AT).toUTCString()} (${url} )`)],
    ["in a routes entry the reader does not keep", (document, url) => void ((document.routes as { path: string }[])[0]!.path = url)],
  ])("hides a value that stands bare in a subject and in a URL %s", (_where, place) => {
    // Built from parts, with no shape the redactor knows on its own.
    const value = ["made", "up", "Zq7", "bare", "value"].join("");
    const bare = (document: Record<string, unknown>) => {
      for (const row of document.verdicts as { subject: string }[]) row.subject = `${row.subject} ${value}`;
    };
    const control = capacityPassFromEvidence(copyOfAccepted(bare), "/audited", NOW);
    expect(JSON.stringify(control.artifact)).toContain(value);
    const dir = copyOfAccepted((document) => {
      bare(document);
      place(document, `https://example.invalid/orders?access_token=${value}`);
    });
    const pass = capacityPassFromEvidence(dir, "/audited", NOW);
    expect(pass.measured).toBe(true);
    expect(pass.artifact.findings).toHaveLength(6);
    expect(JSON.stringify(pass.artifact)).not.toContain(value);
    expect(pass.artifact.findings![0]!.title).toContain("[REDACTED]");
  });

  // GitLab#3616: `(https://…?access_token=value)` read the bracket as part of the value, so the bare value printed.
  it.each([")", "]", "}", ">", ")."])("hides a value whose address has %s set against it", (closing) => {
    const value = ["made", "up", "Zq7", "bracketed", "value"].join("");
    const dir = copyOfAccepted((document) => {
      for (const row of document.verdicts as { subject: string }[]) row.subject = `${row.subject} ${value} (seen at https://example.invalid/orders?access_token=${value}${closing}`;
    });
    const pass = capacityPassFromEvidence(dir, "/audited", NOW);
    expect(pass.measured).toBe(true);
    expect(JSON.stringify(pass.artifact)).not.toContain(value);
  });

  // 337-R1-1: a short word in prose read as an address's fragment blanked that digit in every measurement.
  it.each(["capacity-fixture (ticket #2)", "capacity-fixture ticket #2"])("leaves the measurements as they are when the owner reads %s", (owner) => {
    const read = (change?: (document: Record<string, unknown>) => unknown) => JSON.stringify(capacityPassFromEvidence(copyOfAccepted(change), "/audited", NOW).artifact.findings);
    const changed = read((document) => void ((document.contract as { testData: { owner: string } }).testData.owner = owner));
    expect(changed).toContain("2000 ms");
    expect(changed.split("[REDACTED]")).toHaveLength(read().split("[REDACTED]").length);
  });

  it("refuses evidence already past the freshness window, or dated after it was recorded", () => {
    const stale = capacityPassFromEvidence(ACCEPTED, "/audited", new Date(Date.parse(MEASURED_AT) + 31 * DAY));
    expect(stale.measured).toBe(false);
    expect(stale.artifact.findings!.map((finding) => finding.id)).toEqual([CAPACITY_UNAVAILABLE_ID]);
    expect(stale.artifact.findings![0]!.evidence).toContain(`the capacity evidence was read and refused: evidence.json was measured ${MEASURED_AT}, 31 days before it was recorded, past the 30-day freshness window a recorded pass is held to`);
    // Inside the window it is accepted, to the day.
    expect(capacityPassFromEvidence(ACCEPTED, "/audited", new Date(Date.parse(MEASURED_AT) + 30 * DAY)).measured).toBe(true);

    const early = capacityPassFromEvidence(ACCEPTED, "/audited", new Date(Date.parse(MEASURED_AT) - 6 * 60 * 1000));
    expect(early.measured).toBe(false);
    expect(early.artifact.findings![0]!.evidence).toMatch(/evidence\.json is dated .*, later than the time it was recorded \(.*\) by more than the 5-minute clock tolerance/);
    expect(capacityPassFromEvidence(ACCEPTED, "/audited", new Date(Date.parse(MEASURED_AT) - 4 * 60 * 1000)).measured).toBe(true);
  });

  it("records refused evidence as the M7CAP-00 disclosure, never as a pass with no findings", () => {
    const pass = capacityPassFromEvidence(join(FIXTURES, "rejected-next-version"), "/audited", NOW);
    expect(pass.measured).toBe(false);
    expect(pass.artifact.generatedAt).toBe(NOW.toISOString());
    expect(pass.artifact.findings).toHaveLength(1);
    expect(pass.artifact.findings![0]).toMatchObject({ id: CAPACITY_UNAVAILABLE_ID, confidence: "N/A", taxonomy: "M7 — Capacity not measured" });
    expect(pass.artifact.findings![0]!.evidence).toContain('the capacity evidence was read and refused: evidence.json is schema version "harvey-capacity-evidence/2"');
  });

  it("records a contract capacity-scan refuses, and will not call an admitted contract refused", () => {
    const contract = capacityFixtureContract("https://staging.example.test");
    const pass = capacityPassFromRefusedContract(contract, "/audited", NOW);
    expect(pass.measured).toBe(false);
    expect(pass.artifact.findings![0]!.evidence).toMatch(/does not authorize capacity traffic, so no request was sent: capacity admission refused: production-classified or non-loopback targets require connectedOptIn=true/);
    expect(() => capacityPassFromRefusedContract(capacityFixtureContract("http://127.0.0.1:9"), "/audited", NOW)).toThrow(/the contract is admitted/);
  });

  it("prints the phase of a duplicated budget after a route that ends in a credential word (GitLab#2192)", () => {
    const contract = JSON.parse(JSON.stringify(capacityFixtureContract("http://127.0.0.1:9")).replaceAll("/orders", "/api/token")) as { evidence: { budgets: unknown[] } };
    contract.evidence.budgets.push(contract.evidence.budgets[1]);
    expect(capacityPassFromRefusedContract(contract, "/audited", new Date()).artifact.findings![0]!.evidence).toContain("duplicates the budget for GET /api/token measure. MEASURED: parseCapacityContract");
  });

  it("states the gap as a not-assessed row the report schema admits, with what would change it", () => {
    const finding = capacityUnavailableFinding("the load generator stopped before it wrote a verdict table", "MEASURED: evidence.json is absent", "Run the capacity scan again");
    expect(validateFindings({ meta: {}, findings: [finding] }).errors.filter((error) => !error.startsWith("meta"))).toEqual([]);
    expect(finding).toMatchObject({ id: "M7CAP-00", severity: "Info", confidence: "N/A", category: "Performance" });
    // The renderer prints a not-assessed row's `evidence`, so the reason, its provenance and the way out all sit there.
    expect(finding.evidence).toBe("The capacity tier was requested and produced no accepted evidence: the load generator stopped before it wrote a verdict table. MEASURED: evidence.json is absent. What would change this: Run the capacity scan again.");
    expect(finding.impact).toContain("not a result within budget");
  });

  it("says on the M7 row which of the three states the tier is in", () => {
    const measured = capacityPassFromEvidence(ACCEPTED, "/audited", NOW).artifact;
    const refused = capacityPassFromEvidence(join(FIXTURES, "rejected-no-version"), "/audited", NOW).artifact;
    expect(capacityTierNote([])).toMatch(/^Capacity tier not run: it is opt-in/);
    expect(capacityTierNote([{ module: "M7", target: "/audited", pass: "lighthouse", generatedAt: NOW.toISOString() }])).toMatch(/^Capacity tier not run/);
    expect(capacityTierNote([measured])).toMatch(/^Capacity budgets WERE measured against the engagement contract — recorded capacity pass \(.*1 over budget.*\) supplied 6 finding\(s\) and disclosure\(s\)/);
    expect(capacityTierNote([refused])).toMatch(/^The capacity tier was requested and NOT measured — recorded capacity pass \(.*no accepted evidence\) holds the M7CAP-00 disclosure/);
  });

  // 294-R1-2: `record-pass --module M7 --pass capacity` takes any findings, or none, and no capacity
  // evidence is read on that path. Only a pass carrying the scope row the reader writes from accepted
  // evidence may say the budgets were measured.
  it("says measured only for a pass that carries the scope row the evidence reader writes", () => {
    const measured = capacityPassFromEvidence(ACCEPTED, "/audited", NOW).artifact;
    const empty: RecordedPass = { module: "M7", target: "/audited", pass: "capacity", generatedAt: NOW.toISOString() };
    const handFindings: RecordedPass = { ...empty, findings: measured.findings!.filter((finding) => finding.id !== "M7CAP-SCOPE-00") };
    for (const pass of [empty, handFindings]) {
      const note = capacityTierNote([pass]);
      expect(note).not.toMatch(/WERE measured|NOT measured/);
      expect(note).toMatch(/^Recorded capacity pass \(.*\) contributed findings for its named scope; it holds no capacity evidence capacity-pass accepted \(no M7CAP-SCOPE-00 scope row\), so it does not establish that capacity budgets were measured$/);
    }
    expect(capacityTierNote([measured])).toMatch(/^Capacity budgets WERE measured/);
  });
});

// GitLab #2983 (137-R2-2): a capacity pass that was recorded and rejected is a requested tier, never "not requested".
describe("capacityTierState", () => {
  const stale = { module: "M7", target: "/audited", pass: "capacity", generatedAt: "2026-01-01T00:00:00.000Z" } as const;
  it("reads a rejected capacity pass as not-established, even with no fresh pass", () => {
    expect(capacityTierState([], [stale])).toBe("not-established");
  });
  it("reads no capacity pass anywhere as a gap (GitLab #2989), and ignores a rejected pass of another name", () => {
    expect(capacityTierState([], [])).toBe("not-established");
    expect(capacityTierState([], [{ ...stale, pass: "lighthouse" }])).toBe("not-established");
  });
});
