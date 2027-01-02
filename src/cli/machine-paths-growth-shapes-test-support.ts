import { homedir } from "node:os";

// GitLab #3536, GitLab #4313: texts of punctuation or repeated starts after a path, each of about `n` characters, shared by
// the counted rows of src/machine-paths-work-growth.test.ts and the CPU-time ceiling of src/machine-paths-corpus.test.ts.
export const MACHINE_PATH_GROWTH_SHAPES: readonly (readonly [string, (n: number) => string])[] = [
  ["dots after a path and a space", (n) => `/Users/op/a.ts ${".".repeat(n)}`],
  ["mixed punctuation after a path, then a letter", (n) => `/Users/op/a.ts${".)!:".repeat(Math.floor(n / 4))}x`],
  ["dots after this machine's home, then a letter", (n) => `${homedir()}/a${".".repeat(n)}x`],
  ["a temporary root at every start", (n) => `/tmp:${"/tmp:".repeat(Math.floor(n / 5))}`],
  ["a quoted path at every start", (n) => "'/Users/op/a.ts".repeat(Math.floor(n / 15))],
  ["line numbers after a path", (n) => `/Users/op/a${":1".repeat(Math.floor(n / 2))}`],
  ["the one-segment tree root at every start of one token", (n) => ":/app/".repeat(Math.floor(n / 6))],
  ["a route under the one-segment tree root, repeated", (n) => "x /app/users ".repeat(Math.floor(n / 13))],
];
