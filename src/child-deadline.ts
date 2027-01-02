// GitLab #4031: a tool Harvey starts over a client's folder opens files there by name, and an open of a named pipe waits
// for ever. No list of names covers them all, so each such child has a deadline, and one that passes it is reported as
// not run to completion, never as an empty result. The operator raises either limit for a folder that takes longer.

/** A module's whole command, as run-audit starts it. Everything that command starts ends with it. */
const COMMAND_VARIABLE = "HARVEY_CHILD_DEADLINE_SECONDS";
/** One tool inside a module, where stopping only the tool keeps the rest of that module's result. */
const TOOL_VARIABLE = "HARVEY_TOOL_DEADLINE_SECONDS";

const COMMAND_SECONDS = 4 * 60 * 60;
// A mutation run re-runs the client's suite once per mutant.
const MUTATION_COMMAND_SECONDS = 24 * 60 * 60;

function limitMs(variable: string, seconds: number): number {
  const raw = process.env[variable];
  if (!raw) return seconds * 1000;
  const set = Number(raw);
  if (!Number.isInteger(set) || set < 1 || set > 7 * 86_400) throw new Error(`${variable} is not a whole number of seconds from 1 to ${7 * 86_400}`);
  return set * 1000;
}

export function commandDeadlineMs(argv: readonly string[]): number {
  return limitMs(COMMAND_VARIABLE, argv.includes("mutation-scan") ? MUTATION_COMMAND_SECONDS : COMMAND_SECONDS);
}

export const toolDeadlineMs = (seconds: number): number => limitMs(TOOL_VARIABLE, seconds);
