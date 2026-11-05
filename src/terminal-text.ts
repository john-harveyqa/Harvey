// GitLab #1593: text a child process wrote for a TERMINAL reached the client's Module coverage table.
// A probe that failed quoted the child's output into its coverage reason, and gitleaks prints an
// ASCII-art banner and wraps every log line in ANSI colour codes. Quoted raw, both were rendered
// faithfully into report.html; and the 200-character HEAD cut kept the banner while dropping the
// lines that said why the child stopped.

// CSI (`ESC [ … final`), OSC (`ESC ] … BEL|ST`) and the two-byte escapes.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const ANSI_ESCAPE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g;
// Every other C0 control except tab and newline, plus DEL. `\r` goes too: a progress bar redraws
// a line with it, and a report cell is not a terminal.
// eslint-disable-next-line no-control-regex -- matching control characters is this module's job
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;
// Box drawing, block elements and geometric shapes (U+2500–U+25FF): gitleaks's banner, Semgrep's
// boxed headers, progress bars. A line carrying one is decoration, not a diagnostic.
const DECORATION = /[\u2500-\u25ff]/;

// run-audit's per-run capture directory is `mkdtemp(<tmpdir>/harvey-audit-)`: a random name, and a file
// inside it that is `M3.json` in one run and `M3.invocation-2.json` in a retaining one. A child that
// echoes its `--out` path (hotspot-scan does) or a probe that names the artifact it could not find
// would put that run-unique path into a client-facing reason, so the same failure read differently on
// every run and the elided-prefix count moved with the path's length (GitLab #1723).
const CAPTURE_ARTIFACT_PATH = /\S*\/harvey-audit-[A-Za-z0-9]{6}\/\S*/g;

/** Remove terminal escape sequences and control characters; keep the words. */
export function stripTerminalControls(text: string): string {
  return text.replace(ANSI_ESCAPE, "").replace(CONTROL, "");
}

/**
 * A child's output, made fit to quote in a client-facing reason: escapes and decoration lines
 * removed, run-unique capture paths named only as `<capture artifact>`, lines joined with ` | `, and
 * — when it is longer than `limit` — the TAIL kept, because a child's last lines are where it says
 * why it stopped. The cut is stated, never silent.
 */
export function childOutputExcerpt(output: string, limit = 200): string {
  const text = stripTerminalControls(output)
    .replace(CAPTURE_ARTIFACT_PATH, "<capture artifact>")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !DECORATION.test(line))
    .join(" | ");
  if (text.length <= limit) return text;
  return `[${text.length - limit} earlier characters elided] …${text.slice(-limit)}`;
}
