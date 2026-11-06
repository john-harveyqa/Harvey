import vm from "node:vm";

// TRUE NEGATIVE (N-VM-LITERAL-SCRIPT-TWIN, GitLab #1090): the benign twin of
// src/owasp-node/vm-no-sandbox.ts for harvey-vm-unsafe-sandbox. The same runInNewContext call,
// but the SCRIPT is a string literal the code owns and the context holds only plain data — no
// caller-supplied code and no require/process handed in. The rule's metavariable-pattern excludes
// a literal first argument, which is exactly this boundary: trusted script over untrusted data.
export function allRulesPass(rules: boolean[]) {
  return vm.runInNewContext("rules.every(Boolean)", { rules: [...rules] });
}
