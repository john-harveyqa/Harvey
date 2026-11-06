import { exec } from "node:child_process";

// TRUE NEGATIVE (N-LIB-EXEC-GUARDED-TWIN, GitLab #1090): the benign twin of lib/lib-exec-runner.js
// for harvey-lib-command-injection and harvey-lib-code-injection. Both exported functions still
// reach their sinks (exec, eval) with their parameters, but each parameter is first validated by
// the library throw-guard sanitizer the rules declare: an anchored, positive-class hostname regex
// for ping(), and an exact Set membership test for compute(). Nothing outside the allowlists
// reaches a sink, which is the rules' own stated boundary.
const HOSTNAME = /^[a-z0-9.-]{1,253}$/i;
const FORMULAS = new Set(["1 + 1", "2 * 3", "10 / 4"]);

export function ping(target, callback) {
  if (!HOSTNAME.test(target)) throw new Error("invalid hostname");
  return exec(`ping -c 1 ${target}`, callback);
}

export function compute(formula) {
  if (!FORMULAS.has(formula)) throw new Error("unknown formula");
  return eval(formula);
}
