// The child src/bounded-removal.ts starts (GitLab #4339): removes the one folder it is given, or writes why it could not.
import { rmSync } from "node:fs";

try {
  rmSync(process.argv[2], { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
} catch (error) {
  process.stdout.write(String(error.code ?? "error"));
  process.exitCode = 1;
}
