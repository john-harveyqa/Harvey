// The deadline on the `gh` and `glab` children the shared readers do not start (GitLab #3912): the tooling's writes and
// the reads the sweep does not use. Each call keeps its own spawn and spreads `deadlineOptions` into it.
//
// A killed WRITE may have landed, so its failure says the outcome is unknown and nothing here retries. The parent
// enforces the deadline: a parent that is itself terminated while it waits leaves its child running.
import { HOST_ANSWER_TIMEOUT_SECONDS } from "./rate-limit-retry.js";

export const deadlineOptions = (seconds: number): { timeout: number; killSignal: "SIGKILL" } => ({ timeout: seconds * 1000, killSignal: "SIGKILL" });

export const killedByDeadline = (error: unknown): boolean => (error as { code?: unknown } | null | undefined)?.code === "ETIMEDOUT";

/** Names the request and the deadline, and carries none of the child's arguments, environment or output. */
export const noAnswer = (request: string, seconds: number): string => `no answer to ${request} within ${seconds} s, so the child was killed`;

/** What a write throws: one killed at its deadline has an unknown outcome, any other failure is unchanged. */
export function killedWrite(error: unknown, request: string, seconds: number, settle: string): unknown {
  if (!killedByDeadline(error)) return error;
  return new Error(`outcome UNKNOWN: ${noAnswer(request, seconds)}; the write may have landed. Nothing was retried. ${settle}`);
}

/** `--host-deadline <seconds>` shortens a CLI's wait from HOST_ANSWER_TIMEOUT_SECONDS; it never lengthens it. */
export function cliDeadlineSeconds(argv: readonly string[] = process.argv): number {
  const at = argv.indexOf("--host-deadline");
  if (at < 0) return HOST_ANSWER_TIMEOUT_SECONDS;
  const seconds = Number(argv[at + 1]);
  if (!Number.isInteger(seconds) || seconds <= 0 || seconds > HOST_ANSWER_TIMEOUT_SECONDS) {
    console.error(`--host-deadline: whole seconds from 1 to ${HOST_ANSWER_TIMEOUT_SECONDS}, not ${argv[at + 1]}`);
    process.exit(2);
  }
  return seconds;
}
