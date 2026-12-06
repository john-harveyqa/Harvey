// GitLab #1593: text a child process wrote for a TERMINAL reached the client's Module coverage table. Kept apart from
// src/terminal-text.ts, whose module setup reads the temporary folder, so a module that only strips escapes (the git
// launcher's push summary, GitLab #2504) imports nothing that runs at load.

// CSI (`ESC [ … final`), OSC (`ESC ] … BEL|ST`) and the two-byte escapes.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const ANSI_ESCAPE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g;
// Every other C0 control except tab and newline, plus DEL. `\r` goes too: a progress bar redraws
// a line with it, and a report cell is not a terminal.
// eslint-disable-next-line no-control-regex -- matching control characters is this module's job
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;

/** Remove terminal escape sequences and control characters; keep the words. */
export function stripTerminalControls(text: string): string {
  return text.replace(ANSI_ESCAPE, "").replace(CONTROL, "");
}
