// M7 capacity scan (GitLab #1149, #1150).
//
//   tools/harvey-tsx src/cli/capacity-scan.ts --contract <capacity-contract.json>
//       Runs the bounded load a version 1 contract admits and prints its receipt.
//
//   tools/harvey-tsx src/cli/capacity-scan.ts --contract <capacity-contract.json> --out <empty-directory>
//       Also collects the evidence the contract's terms authorize and writes the artifact family:
//       samples.json, resources.json, pool.json, queries.json, plans.json (as observed) and
//       evidence.json (per-route metrics and the verdict table against the contract's own budgets).
//
// Query plans need HARVEY_CAPACITY_DB_URL, a connection URI for the database the contract names.
// It is read from the environment and never from the command line, where a process listing shows it.
//
// Exit 0: the run completed; an over-budget verdict is a result, not a failure. Exit 2: refused
// before any request was sent. Exit 1: the run started and its evidence could not be completed.
import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { arg, assertKnownFlags } from "./args.js";
import { requireEmptyCapacityArtifactDirectory, writeCapacityArtifacts } from "../capacity-artifact.js";
import { admitCapacityContract, parseCapacityContract, type CapacityDatabaseIdentity } from "../capacity-contract.js";
import { collectCapacityEvidence } from "../capacity-evidence.js";
import { CapacityEvidenceError, capacityNotAssessed, type CapacityNotAssessed } from "../capacity-metrics.js";
import { CapacityDatabaseRefusal, openCapacitySqlSession, type CapacitySqlSession } from "../capacity-postgres.js";
import { executeCapacityScan } from "../capacity-runner.js";
import { isSessionTlsRefusal } from "../scan/session-tls.js";

const USAGE = "usage: tools/harvey-tsx src/cli/capacity-scan.ts --contract <capacity-contract.json> [--out <empty-directory>]";
assertKnownFlags(["--contract", "--out"]);

const describe = (error: unknown): string => (error instanceof Error ? `${error.name}: ${error.message}` : String(error));

/**
 * An error's code when it is a plain identifier (ECONNREFUSED, 28P01, CONNECT_TIMEOUT). Once the
 * connection string is in scope this is all that is kept of an error Harvey did not write: a driver's
 * message can quote the host, the role or the string itself (288-S1-1).
 */
function errorCode(error: unknown): string | null {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code) ? code : null;
}

/**
 * Unset or unusable is an explicit not-assessed record; neither stops the load evidence from being
 * written. Nothing returned from here holds any part of the connection string: a refusal is one of
 * capacity-postgres.ts's fixed sentences about the contract's database, and anything else is a code.
 */
async function openSqlSession(database: CapacityDatabaseIdentity): Promise<CapacitySqlSession | CapacityNotAssessed> {
  const connection = process.env.HARVEY_CAPACITY_DB_URL;
  const rerun = `Set HARVEY_CAPACITY_DB_URL to a connection URI for ${database.host}:${database.port}/${database.name}, the database the contract names, and rerun.`;
  if (connection === undefined || connection === "") {
    return capacityNotAssessed("No database connection was given, so no query plan was collected.", "MEASURED: the environment variable HARVEY_CAPACITY_DB_URL is unset.", rerun, "not-observed");
  }
  try {
    return await openCapacitySqlSession(connection, database);
  } catch (error) {
    if (error instanceof CapacityDatabaseRefusal) {
      return capacityNotAssessed(`The plan collector refused the database connection: ${error.message}.`, "MEASURED: HARVEY_CAPACITY_DB_URL was compared with contract.evidence.plans.database.", rerun, "not-observed");
    }
    // GitLab #2344: Harvey's own sentence, built from the TLS mode and an error code, never from the connection string.
    if (isSessionTlsRefusal(error)) {
      return capacityNotAssessed(`The plan collector stopped before signing in, so no query plan was collected and no password was sent: ${(error as Error).message}.`, "MEASURED: the TLS the session required (PGSSLMODE, PGSSLROOTCERT and the connection string's sslmode) was asked of the server before the startup message.", `${rerun} Connect to a server that offers the TLS required, or correct PGSSLMODE or PGSSLROOTCERT.`, "not-observed");
    }
    return capacityNotAssessed("The database could not be reached, so no query plan was collected.", `TRIED: connecting with HARVEY_CAPACITY_DB_URL failed (${errorCode(error) ?? "no error code"}).`, rerun, "not-observed");
  }
}

const contractPath = arg("--contract");
const outDir = arg("--out");

if (contractPath === undefined) {
  console.error(USAGE);
  process.exitCode = 2;
} else {
  let input: unknown;
  let admitted = false;
  try {
    input = JSON.parse(readFileSync(contractPath, "utf8")) as unknown;
    const contract = parseCapacityContract(input);
    if (outDir === undefined) {
      // A version 2 contract states evidence terms. A bare receipt would read as a run that honoured them.
      if (contract.evidence !== null) throw new Error("the contract states evidence terms (version 2); pass --out <empty-directory> to collect them");
      console.log(JSON.stringify(await executeCapacityScan(input), null, 2));
    } else {
      admitCapacityContract(contract);
      requireEmptyCapacityArtifactDirectory(outDir);
      admitted = true;
    }
  } catch (error) {
    console.error(`capacity scan refused: ${describe(error)}`);
    process.exitCode = 2;
  }

  if (outDir !== undefined && admitted) {
    try {
      const evidence = await collectCapacityEvidence(input, { openSqlSession });
      const files = writeCapacityArtifacts(outDir, evidence.raw, evidence.normalized);
      const { counts, verdicts, notAssessed } = evidence.normalized;
      console.log(JSON.stringify({ out: outDir, files, counts, verdicts, notAssessed }, null, 2));
    } catch (error) {
      // The connection string was in scope during this block, so only Harvey's own evidence errors print their text.
      const detail = error instanceof CapacityEvidenceError ? describe(error) : `${error instanceof Error ? error.name : "unknown error"} (${errorCode(error) ?? "no error code"})`;
      console.error(`capacity scan failed after it started: ${detail}`);
      process.exitCode = 1;
    }
  }
}
