import { clientSandbox } from "./client-sandbox.js";
import { newDenialTag, watchSandboxDenials } from "./sandbox-denials.js";

/**
 * First statement of a test marked "(needs sandbox reports)" (GitLab #2526, #2579). On a host whose account may not read the
 * sandbox's reports (a standard macOS account) the product answers `unknown` for a sandboxed failure, as designed, and the
 * test would assert the administrator-account answer. Asking the stream first makes the test end with the account's reason in
 * its message, the one failure ci/gitlab/run-macos-sandbox-tests.sh reports as NOT RUN; any other failure still fails the job.
 * Without a sandbox there is no stream to ask, and the tests that run there assert the no-sandbox answer.
 */
export async function requireSandboxReports(): Promise<void> {
  if (clientSandbox().kind !== "seatbelt") return;
  const watch = await watchSandboxDenials(newDenialTag(), 1000);
  if ("unobserved" in watch) throw new Error(watch.unobserved);
  watch.cancel();
}
