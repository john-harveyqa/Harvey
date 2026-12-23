# M7 capacity captures: provenance

RECORDED, not hand-written. Each directory here is the evidence family `capacity-scan --out` writes
(`evidence.json` and the five raw files it names by digest), produced by Harvey's own collectors
(`src/capacity-evidence.ts#collectCapacityEvidence`, `src/capacity-artifact.ts#writeCapacityArtifacts`)
against the disposable loopback fixture in `src/cli/capacity-fixture-test-support.ts`. Beside it sit
`contract.json`, the engagement contract the run was started with, and `fixture-options.json`, what
the fixture was told to do wrong.

`src/scan/m7-capacity-corpus.ts` scores them for the M7/dynamic cell of the effectiveness result
(GitLab #1118). It does not trust the recorded verdicts: it recomputes the verdict table from the raw
files with the code in the tree and reports any row that no longer comes out as recorded.

**Do not hand-edit these files.** `evidence.json` records the size and SHA-256 of each raw file and
the reader refuses a directory where they differ. If the evidence schema or the verdict rule changes,
record the captures again.

## What was recorded

Recorded once, 2026-12-22, Node 24.19.0 on macOS arm64, in one run of the recorder below. The first
run is the one committed; nothing was re-rolled to get a cleaner result.

| Capture | Fixture | Contract | Over budget in the recording |
|---|---|---|---|
| `healthy` | defaults | serial | none |
| `n-plus-one` | `ordersQueries: 12` | serial | `GET /orders` queries per request, 12 against 3 |
| `slow-route` | `fastDelayMs: 250` | serial | `GET /fast` p95 254 ms against 100; throughput of both routes below 5 per second |
| `failing-route` | defaults | serial, plus `GET /error` | `GET /error` error rate 1 against 0 |
| `pool-healthy` | defaults (pool of 10) | `GET /orders` only, concurrency 3 | none |
| `pool-exhausted` | `poolSize: 1` | `GET /orders` only, concurrency 3 | pool saturation 1 against 0.5; 2 waiting against 0 |

"Serial" is the fixture's own contract (`capacityFixtureContract`) with a p95 ceiling of 100 ms on
`GET /fast` and a throughput floor of 5 requests per second on every route. A capture and its twin
share one contract shape; only the fixture's options differ. Requests are serial in the first four,
so in `slow-route` the slow route holds the lane and `GET /orders` falls below its floor as well:
that row is labelled, not left as noise.

Each capture's origin is `http://127.0.0.1:<port>` with the port the fixture bound for that run.
Timings, memory and CPU readings are those of the recording machine and are different on every
recording; the labelled rows were chosen with margins wide enough to hold across machines (2 ms
against a 100 ms ceiling, 250 ms against it).

## Recording them again

Save the script below outside the checkout, replace `<checkout>` with the absolute path of the
checkout, and run it with an empty output directory:

```
tools/harvey-tsx <private directory>/record.ts <empty output directory>
```

Then replace the six directories here with the ones it wrote, and run
`pnpm test:file src/effectiveness-result.test.ts`. A recording in which a labelled twin is not
within budget, or an unlabelled row is over, fails that file: fix the cause (a loaded machine is
the likely one) and record again; do not edit the answer key to fit a recording.

```ts
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { writeCapacityArtifacts } from "<checkout>/src/capacity-artifact.js";
import { collectCapacityEvidence } from "<checkout>/src/capacity-evidence.js";
import { CAPACITY_FIXTURE_PATHS, capacityFixtureContract, startCapacityFixture, type CapacityFixtureOptions } from "<checkout>/src/cli/capacity-fixture-test-support.js";

type Contract = ReturnType<typeof capacityFixtureContract>;
const OUT = process.argv[2]!;

// One contract for the serial captures: a p95 ceiling on /fast a healthy fixture meets with a wide
// margin, and a throughput floor on both routes. Only the fixture's options differ between a
// capture and its twin.
const serial = (contract: Contract): void => {
  (contract.evidence.budgets[0]!.latencyMs as { p95: number }).p95 = 100;
  for (const budget of contract.evidence.budgets) budget.minThroughputPerSecond = 5;
};
const withErrorRoute = (contract: Contract): void => {
  serial(contract);
  contract.routes.push({ path: CAPACITY_FIXTURE_PATHS.error, method: "GET" });
  contract.evidence.budgets.push({ ...contract.evidence.budgets[0], path: CAPACITY_FIXTURE_PATHS.error });
};
const concurrentOrders = (contract: Contract): void => {
  contract.routes = [{ path: CAPACITY_FIXTURE_PATHS.orders, method: "GET" }];
  contract.evidence.budgets = contract.evidence.budgets.filter((budget) => budget.path === CAPACITY_FIXTURE_PATHS.orders);
  contract.budget.concurrency = 3;
};

const CAPTURES: readonly { name: string; options: CapacityFixtureOptions; adjust: (contract: Contract) => void }[] = [
  { name: "healthy", options: {}, adjust: serial },
  { name: "n-plus-one", options: { ordersQueries: 12 }, adjust: serial },
  { name: "slow-route", options: { fastDelayMs: 250 }, adjust: serial },
  { name: "failing-route", options: {}, adjust: withErrorRoute },
  { name: "pool-healthy", options: {}, adjust: concurrentOrders },
  { name: "pool-exhausted", options: { poolSize: 1 }, adjust: concurrentOrders },
];

async function main(): Promise<void> {
for (const capture of CAPTURES) {
  const fixture = await startCapacityFixture(capture.options);
  try {
    const contract = capacityFixtureContract(fixture.origin);
    capture.adjust(contract);
    const evidence = await collectCapacityEvidence(contract, { openSqlSession: async () => { throw new Error("no capture allowlists a hot query"); } });
    const dir = join(OUT, capture.name);
    writeCapacityArtifacts(dir, evidence.raw, evidence.normalized);
    writeFileSync(join(dir, "contract.json"), JSON.stringify(contract, null, 2) + "\n");
    writeFileSync(join(dir, "fixture-options.json"), JSON.stringify(capture.options, null, 2) + "\n");
    console.log(capture.name, JSON.stringify(evidence.normalized.counts), evidence.normalized.verdicts.filter((row) => row.verdict === "over-budget").map((row) => row.subject + " " + row.metric + " " + row.observed + ">" + row.budget).join("; "));
  } finally {
    await fixture.close();
  }
}
}
void main();
```
