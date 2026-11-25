// GitLab #1889 (MR !295 findings 295-R2-1 and 295-R2-2): which CMD and ENTRYPOINT the image a Dockerfile
// builds by default actually runs. A line regex gets this wrong: a HEALTHCHECK continued onto a `CMD ...`
// line and a heredoc body line starting `from` both read as instructions, and a lookahead to end of file
// from every line is quadratic. This reads the file once, the way BuildKit's parser does for the parts
// that decide it:
//   - instruction keywords are case-insensitive;
//   - the `# escape=` parser directive (backslash or backtick) is honoured, and directives end at the
//     first line that is not one;
//   - a line ending in the escape character (trailing blanks allowed) continues onto the next, and comment
//     and blank lines inside a continued instruction are dropped;
//   - comment lines (first non-blank character `#`) are skipped;
//   - a RUN, COPY or ADD (also after ONBUILD) that opens heredocs (`<<EOF`, `<<-EOF`, `<<"EOF"`, `<<'EOF'`)
//     is followed by their bodies, skipped up to each delimiter line in turn;
//   - FROM starts a stage. A stage built FROM an earlier stage's name starts with that stage's CMD and
//     ENTRYPOINT; any other base contributes nothing this file can read. Within a stage the last CMD and the
//     last ENTRYPOINT are the effective ones, and an ENTRYPOINT clears a CMD the stage only inherited (BuildKit
//     resets an inherited CMD when ENTRYPOINT is set and the stage has not set its own). HEALTHCHECK ... CMD
//     and ONBUILD CMD are their own instructions, not the stage's command.
// The final stage is the one `docker build` produces without `--target`.

interface DockerInstruction {
  /** Upper-cased instruction keyword. */
  keyword: string;
  /** Everything after the keyword, continuation lines joined, trimmed. */
  args: string;
  /** 1-based first and last physical line of the instruction. */
  line: number;
  endLine: number;
}

interface FinalStageCommands {
  cmd?: DockerInstruction;
  entrypoint?: DockerInstruction;
  /** The final stage's own `AS` name, lower-cased, when it has one (GitLab !339 339-R3-1). */
  name?: string;
}

// Only the head is a regex. `=[ \t]*(.+)$` after it backtracked quadratically on `# a=<blanks>` followed by
// U+2028 or `\r` (GitLab #2179); `directive` reads the value in code and keeps that pattern's match set.
const DIRECTIVE_HEAD = /^#[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=/;

function directive(line: string): { name: string; value: string } | undefined {
  const head = DIRECTIVE_HEAD.exec(line);
  if (!head) return undefined;
  const rest = line.slice(head[0].length);
  if (rest === "" || /[\r\u2028\u2029]/.test(rest)) return undefined;
  return { name: head[1]!, value: trimTrailingBlanks(rest.replace(/^[ \t]+/, "")) };
}

/** `text` without trailing spaces and tabs. A scan from the end: a regex such as `/[ \t]+$/` is quadratic on a long blank run (GitLab #2129). */
function trimTrailingBlanks(text: string): string {
  let end = text.length;
  while (end > 0 && (text[end - 1] === " " || text[end - 1] === "\t")) end--;
  return end === text.length ? text : text.slice(0, end);
}
const HEREDOC_INSTRUCTIONS = new Set(["RUN", "COPY", "ADD"]);
// BuildKit reads a heredoc from a whole shell word that starts `<<` (an optional fd number first), so
// `cat<<EOF` is not one; `<<<` is a here-string.
const HEREDOC = /(?:^|[ \t])\d*<<(?!<)(-?)(["']?)([^\s"'<>|;&()]+)\2/g;

const isBlankOrComment = (line: string): boolean => /^[ \t]*(?:#|$)/.test(line);

function instructions(text: string): DockerInstruction[] {
  const lines = text.split("\n").map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
  const out: DockerInstruction[] = [];
  let escape = "\\";
  let directives = true;
  let i = 0;
  while (i < lines.length) {
    const first = lines[i]!;
    if (directives) {
      const parsed = directive(first);
      if (parsed) {
        const { value } = parsed;
        if (parsed.name.toLowerCase() === "escape" && (value === "\\" || value === "`")) escape = value;
        i++;
        continue;
      }
      directives = false;
    }
    if (isBlankOrComment(first)) {
      i++;
      continue;
    }
    const start = i;
    const parts: string[] = [];
    let current = first;
    for (;;) {
      const body = trimTrailingBlanks(current);
      if (!body.endsWith(escape)) {
        parts.push(current);
        break;
      }
      parts.push(body.slice(0, -1));
      i++;
      while (i < lines.length && isBlankOrComment(lines[i]!)) i++;
      if (i >= lines.length) break;
      current = lines[i]!;
    }
    const end = Math.min(i, lines.length - 1);
    i++;
    const joined = parts.join("").trim();
    if (joined === "") continue;
    const keyword = /^\S+/.exec(joined)![0].toUpperCase();
    const args = joined.slice(keyword.length).trim();
    out.push({ keyword, args, line: start + 1, endLine: end + 1 });
    const inner = keyword === "ONBUILD" ? /^\S+/.exec(args)?.[0].toUpperCase() ?? "" : keyword;
    if (!HEREDOC_INSTRUCTIONS.has(inner)) continue;
    for (const heredoc of args.matchAll(HEREDOC)) {
      const stripTabs = heredoc[1] === "-";
      const delimiter = heredoc[3]!;
      while (i < lines.length) {
        const bodyLine = stripTabs ? lines[i]!.replace(/^\t+/, "") : lines[i]!;
        i++;
        if (bodyLine === delimiter) break;
      }
    }
  }
  return out;
}

interface Stage extends FinalStageCommands {
  cmdSet: boolean;
}

/** The CMD and ENTRYPOINT in effect in the final build stage of `text`, each where it is written. */
export function finalStageCommands(text: string): FinalStageCommands {
  const named = new Map<string, Stage>();
  let stage: Stage | undefined;
  for (const instruction of instructions(text)) {
    if (instruction.keyword === "FROM") {
      const words = instruction.args.split(/\s+/).filter((word) => !word.startsWith("--"));
      const base = named.get((words[0] ?? "").toLowerCase());
      const name = words[1]?.toLowerCase() === "as" && words[2] ? words[2].toLowerCase() : undefined;
      stage = { cmd: base?.cmd, entrypoint: base?.entrypoint, cmdSet: false, ...(name !== undefined ? { name } : {}) };
      if (name !== undefined) named.set(name, stage);
    } else if (stage && instruction.keyword === "CMD") {
      stage.cmd = instruction;
      stage.cmdSet = true;
    } else if (stage && instruction.keyword === "ENTRYPOINT") {
      stage.entrypoint = instruction;
      if (!stage.cmdSet) stage.cmd = undefined;
    }
  }
  return { ...(stage?.cmd ? { cmd: stage.cmd } : {}), ...(stage?.entrypoint ? { entrypoint: stage.entrypoint } : {}), ...(stage?.name !== undefined ? { name: stage.name } : {}) };
}
