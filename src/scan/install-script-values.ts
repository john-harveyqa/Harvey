import { redactSecrets } from "../secret-redact.js";

// GitLab #4088: the credential values of an install script, found by reading the script as the shell does. Each word is known
// by the command that receives it, so a value is hidden only where that command takes it as data: `mysql -p "a/;./x.sh"` is one
// password, `mysql() { sh -c "$2"; }; mysql -p "a/;./x.sh"` runs a program. A text that a shell is handed (`sh -c`, `eval`,
// `ssh`, `echo ... | sh`) is read again as a script, so a command in it is never part of a value. Positions are those of the
// script as written. A command substitution inside a value is left out of it: the row is read to see what runs.
//
// Bounds, each of which leaves the rest of the script to the row's other rules: NESTING_MAX substitutions, brackets or commands
// that start one another (`sudo env ...`) inside each other, TEXT_DEPTH_MAX handed texts inside each other, and REREAD_MAX second readings of a command that the shell itself refuses (a quote mark or an
// opening with no close). Every reading is one pass over its text, and all of them together read at most WORK_PER_CHARACTER times
// the script's length, whatever they multiply to.
const NESTING_MAX = 24;
const TEXT_DEPTH_MAX = 4;
const REREAD_MAX = 8;
const WORK_PER_CHARACTER = 32;

const LITERAL = 0;
const EXPANSION = 1; // `$NAME`, `${...}`: the text names a value and is none
const SUBSTITUTION = 2; // one character that stands for `$(...)` or backquotes
const HOLE = "\uFFFC";

// A text with the place in the script of each of its characters: a character written `\x` starts at its backslash.
// `kinds`: what the shell that made the text of it put there. A text that a second shell reads keeps them, so a substitution the
// first one ran is still seen in it.
interface Text { chars: string; from: number[]; to: number[]; kinds: number[] }
interface Word extends Text { bare: boolean[] } // `bare`: outside quote marks and not escaped
interface Command {
  words: Word[];
  shown: boolean; // it stands in no substitution
  owner: string | undefined; // the function whose body it stands in
}
type Span = [number, number];

class Unread extends Error {}
class Unclosed extends Error {
  constructor(readonly at: number, readonly mark: string) {
    super("unclosed");
  }
}

const isBlank = (c: string | undefined): boolean => c === " " || c === "\t";
const isMeta = (c: string | undefined): boolean => c === undefined || " \t\n;&|()<>".includes(c);
const RESERVED = new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "coproc", "in"]);

// Reads one text into its simple commands, in order.
class ShellReader {
  readonly commands: Command[] = [];
  private i = 0;
  private nesting = 0;
  private owner: string | undefined;
  private inner = 0; // how many substitutions this reading is in
  private commandAt = 0;
  private readonly opened: number[] = []; // where each substitution that is being read starts
  private readonly heredocs: { end: string; tabs: boolean; literal: boolean }[] = [];
  constructor(private readonly text: Text, private readonly literal: ReadonlySet<number>, start: number, private readonly reading: Reading, private readonly bodies: Map<number, Text>) {
    this.i = start;
  }

  // Reads to the end. Returns where to read again from, and which mark to take as a character then, when the shell finds no close.
  read(): { from: number; literal: number } | undefined {
    try {
      while (this.i < this.text.chars.length) {
        this.list();
        this.i++; // a `)` with no opening
      }
    } catch (error) {
      if (error instanceof Unread) return undefined;
      if (!(error instanceof Unclosed)) throw error;
      let literal = this.opened[0] ?? error.at;
      if (this.opened.length === 0 && (error.mark === '"' || error.mark === "'")) {
        for (let k = this.commandAt; k < error.at; k++) {
          if (this.text.chars[k] === "\\") k++;
          else if (this.text.chars[k] === error.mark && !this.literal.has(k)) {
            literal = k;
            break;
          }
        }
      }
      return { from: this.commandAt, literal };
    }
    return undefined;
  }

  private get c(): string | undefined {
    return this.text.chars[this.i];
  }
  private continuation(): boolean {
    return this.c === "\\" && this.text.chars[this.i + 1] === "\n";
  }

  // The commands up to the end, or up to the `)` that closes the bracket at `openedAt`, which is left to the caller.
  private list(openedAt?: number): void {
    if (++this.nesting > NESTING_MAX) throw new Unread();
    const { chars } = this.text;
    let command: Command = { words: [], shown: this.inner === 0, owner: this.owner };
    let cases = 0;
    let defining: string | undefined;
    const bodies: (string | undefined)[] = [];
    const end = (): void => {
      if (command.words.length > 0) this.commands.push(command);
      command = { words: [], shown: this.inner === 0, owner: this.owner };
    };
    for (;;) {
      while (isBlank(this.c) || this.continuation()) this.i += this.c === "\\" ? 2 : 1;
      if (command.words.length === 0 && openedAt === undefined) this.commandAt = this.i;
      const c = this.c;
      if (c === undefined) {
        if (openedAt !== undefined) throw new Unclosed(openedAt, "(");
        end();
        break;
      }
      if (c === "#") {
        while (this.c !== undefined && this.c !== "\n") this.i++;
        continue;
      }
      if (c === "\n" || c === ";" || c === "&" || c === "|") {
        end();
        this.i++;
        if (c === "\n") this.readHeredocs();
        continue;
      }
      if (c === ")") {
        if (cases === 0) {
          end();
          break;
        }
        end();
        this.i++;
        continue;
      }
      if (c === "(") {
        const name = command.words.length === 1 ? command.words[0]!.chars : undefined;
        const empty = /^\([ \t]*\)/.exec(chars.slice(this.i, this.i + 16));
        if (name !== undefined && empty !== null) {
          defining = name;
          command.words = [];
          this.i += empty[0].length;
          continue;
        }
        const outer = this.owner;
        if (defining !== undefined) this.owner = defining;
        defining = undefined;
        this.list(this.i++);
        this.owner = outer;
        this.i++;
        end();
        continue;
      }
      const redirect = /^\d*(?:<<<|<<-?|<>|>>|>\||[<>]&?)/.exec(chars.slice(this.i, this.i + 12))?.[0];
      if (redirect !== undefined && !(redirect.length === 1 && chars[this.i + 1] === "(")) {
        this.i += redirect.length;
        while (isBlank(this.c) || this.continuation()) this.i += this.c === "\\" ? 2 : 1;
        if (isMeta(this.c)) continue;
        const target = this.word();
        if (redirect.includes("<<") && this.owner !== undefined) this.reading.opaque.add(this.owner); // its text can hold the arguments
        if (/<<-?$/.test(redirect)) this.heredocs.push({ end: target.chars, tabs: redirect.endsWith("-"), literal: target.bare.includes(false) });
        continue;
      }
      const word = this.word();
      const plain = command.words.length === 0 && word.bare.every(Boolean) ? word.chars : "";
      if (plain === "{") bodies.push(this.owner);
      if (plain === "{" && defining !== undefined) this.owner = defining;
      // A body of another kind (`f() if ...; fi`) is not read as the function's own commands, so the function is one that may do anything.
      if (defining !== undefined && plain !== "{") this.reading.opaque.add(defining);
      defining = undefined;
      if (plain === "}" && bodies.length > 0) this.owner = bodies.pop();
      if (plain === "case") cases++;
      if (plain === "esac") cases = Math.max(0, cases - 1);
      command.owner = this.owner;
      if (plain === "function") {
        while (isBlank(this.c)) this.i++;
        if (!isMeta(this.c)) defining = this.word().chars;
        const empty = /^[ \t]*\([ \t]*\)/.exec(chars.slice(this.i, this.i + 16));
        this.i += empty?.[0].length ?? 0;
        continue;
      }
      if (!RESERVED.has(plain) && plain !== "esac") command.words.push(word);
    }
    this.nesting--;
  }

  private readHeredocs(): void {
    const { chars } = this.text;
    for (const { end, tabs, literal } of this.heredocs.splice(0)) {
      const start = this.i;
      let stop = chars.length;
      let next = chars.length;
      for (let at = this.i; at < chars.length;) {
        const eol = chars.indexOf("\n", at);
        const lineEnd = eol < 0 ? chars.length : eol;
        const line = chars.slice(at, lineEnd);
        if ((tabs ? line.replace(/^\t+/, "") : line) === end) {
          [stop, next] = [at, Math.min(lineEnd + 1, chars.length)];
          break;
        }
        at = lineEnd + 1;
      }
      const place = this.text.from[start] ?? -1;
      if (literal) this.bodies.set(place, slice(this.text, start, stop));
      else {
        // The shell runs a substitution in it, quote marks or not, and takes the backslash off what it would act on.
        const body = this.blank();
        while (this.i < stop) {
          if (this.c === "\\" && /[$`\\\n]/.test(chars[this.i + 1] ?? "")) {
            if (chars[this.i + 1] !== "\n") this.add(body, this.i + 1, chars[this.i + 1]!, LITERAL, false, this.i);
            this.i += 2;
          } else if (this.c === "`" || (this.c === "$" && this.opening() !== undefined)) this.substitution(body);
          else this.add(body, this.i, chars[this.i++]!, LITERAL, false);
        }
        this.bodies.set(place, body);
      }
      this.i = next;
    }
  }

  private blank(): Word {
    return { chars: "", from: [], to: [], kinds: [], bare: [] };
  }
  private add(word: Word, index: number, char: string, kind: number, bare: boolean, first = index): void {
    word.chars += char;
    word.from.push(this.text.from[first]!);
    word.to.push(this.text.to[index]!);
    word.kinds.push(Math.max(kind, this.text.kinds[index]!));
    word.bare.push(bare);
  }

  private word(): Word {
    const word = this.blank();
    const { chars } = this.text;
    while (this.i < chars.length) {
      const c = chars[this.i]!;
      if (this.literal.has(this.i)) this.add(word, this.i++, c, LITERAL, false);
      else if (c === "\\") {
        if (chars[this.i + 1] !== "\n") this.add(word, Math.min(this.i + 1, chars.length - 1), chars[this.i + 1] ?? "\\", LITERAL, false, this.i);
        this.i += 2;
      } else if (c === "'") this.singleQuoted(word);
      else if (c === '"') this.doubleQuoted(word);
      else if (c === "$" || c === "`") this.expansion(word, true);
      else if ((c === "<" || c === ">") && chars[this.i + 1] === "(" && word.chars === "") this.substitution(word);
      else if (c === "(" && /^[A-Za-z_]\w*\+?=$/.test(word.chars)) {
        // An array: its items are words, not commands.
        const before = this.commands.length;
        this.inner++;
        this.list(this.i++);
        this.inner--;
        this.i++;
        this.commands.length = before;
      } else if (isMeta(c)) break;
      else this.add(word, this.i++, c, LITERAL, true);
    }
    return word;
  }

  private singleQuoted(word: Word): void {
    const open = this.i;
    const close = this.text.chars.indexOf("'", open + 1);
    if (close < 0) throw new Unclosed(open, "'");
    for (let k = open + 1; k < close; k++) this.add(word, k, this.text.chars[k]!, LITERAL, false);
    this.i = close + 1;
  }

  private doubleQuoted(word: Word): void {
    const { chars } = this.text;
    const open = this.i++;
    for (;;) {
      const c = this.c;
      if (c === undefined) throw new Unclosed(open, '"');
      if (this.literal.has(this.i)) this.add(word, this.i++, c, LITERAL, false);
      else if (c === '"') break;
      else if (c === "\\" && /["\\$`\n]/.test(chars[this.i + 1] ?? "")) {
        if (chars[this.i + 1] !== "\n") this.add(word, this.i + 1, chars[this.i + 1]!, LITERAL, false, this.i);
        this.i += 2;
      } else if (c === "$" || c === "`") this.expansion(word, false);
      else this.add(word, this.i++, c, LITERAL, false);
    }
    this.i++;
  }

  // `$'...'`: a written escape is one character.
  private dollarQuoted(word: Word): void {
    const { chars } = this.text;
    const open = this.i;
    let k = open + 2;
    while (k < chars.length && chars[k] !== "'") {
      if (chars[k] !== "\\") {
        this.add(word, k, chars[k]!, LITERAL, false);
        k++;
        continue;
      }
      const escape = /^\\(?:x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|[0-7]{1,3}|[^])/.exec(chars.slice(k, k + 6));
      if (escape === null) break;
      const length = escape[0].length;
      this.add(word, k + length - 1, chars[k + 1] === "n" ? "\n" : length === 2 ? chars[k + 1]! : "?", LITERAL, false, k);
      k += length;
    }
    if (chars[k] !== "'") throw new Unclosed(open + 1, "'");
    this.i = k + 1;
  }

  // Whether `$` here opens a substitution, past written line breaks: the index of its bracket.
  private opening(): number | undefined {
    let k = this.i + 1;
    while (this.text.chars[k] === "\\" && this.text.chars[k + 1] === "\n") k += 2;
    return this.text.chars[k] === "(" ? k : undefined;
  }

  private expansion(word: Word, outside: boolean): void {
    const { chars } = this.text;
    const next = chars[this.i + 1];
    if (this.c === "`" || this.opening() !== undefined) return this.substitution(word, !outside);
    if (outside && next === "'" && this.reading.ansi) return this.dollarQuoted(word);
    if (outside && next === "'") return this.add(word, this.i, "$", LITERAL, true, this.i++);
    if (outside && next === '"') {
      this.i++;
      return;
    }
    const start = this.i;
    if (next === "{") {
      this.i += 2;
      for (let quoted = false; this.c !== "}" || quoted; this.i++) {
        if (this.c === undefined) throw new Unclosed(start, "{");
        if (this.c === '"') quoted = !quoted;
        else if (this.c === "\\") this.i++;
        else if (this.c === "`" || (this.c === "$" && this.opening() !== undefined)) {
          this.substitution(this.blank());
          this.i--;
        } else if (this.c === "$" && chars[this.i + 1] === "{") {
          if (++this.nesting > NESTING_MAX) throw new Unread();
          this.expansion(this.blank(), false);
          this.nesting--;
          this.i--;
        }
      }
      this.i++;
    } else if (next === "[") {
      const close = chars.indexOf("]", start);
      if (close < 0) throw new Unclosed(start, "[");
      this.i = close + 1;
    } else this.i += /^\$(?:[A-Za-z_]\w*|[\d@*#?$!-])/.exec(chars.slice(start, start + 129))?.[0].length ?? 1;
    const kind = this.i - start > 1 ? EXPANSION : LITERAL;
    for (let k = start; k < this.i; k++) this.add(word, k, chars[k]!, kind, false);
  }

  // `$(...)`, `<(...)` or backquotes: its commands are read, and one character stands for it in the word.
  private substitution(word: Word, quoted = false): void {
    const { chars, from, to, kinds } = this.text;
    const start = this.i;
    this.inner++;
    this.opened.push(start);
    if (this.c === "`") {
      if (++this.nesting > NESTING_MAX) throw new Unread();
      const body: Text = { chars: "", from: [], to: [], kinds: [] };
      let k = start + 1;
      for (; chars[k] !== "`"; k++) {
        if (k >= chars.length) throw new Unclosed(start, "`");
        const first = k;
        if (chars[k] === "\\" && (quoted ? /[`\\$"]/ : /[`\\$]/).test(chars[k + 1] ?? "")) k++;
        body.chars += chars[k]!;
        body.from.push(from[first]!);
        body.to.push(to[k]!);
        body.kinds.push(kinds[k]!);
      }
      for (const command of readCommands(body, this.reading, NESTING_MAX - this.nesting, this.bodies)) this.commands.push({ ...command, shown: false, owner: command.owner ?? this.owner });
      this.nesting--;
      this.i = k + 1;
    } else {
      const bracket = this.c === "$" ? this.opening()! : this.i + 1;
      const sum = chars[bracket + 1] === "(" ? arithmeticEnd(chars, bracket) : undefined;
      if (sum !== undefined) this.i = sum;
      else {
        this.i = bracket + 1;
        this.list(start);
        this.i++;
      }
    }
    this.inner--;
    this.opened.pop();
    this.add(word, this.i - 1, HOLE, SUBSTITUTION, false, start);
  }
}

// The end of `((...))` when its last two brackets stand together, which makes it a sum.
function arithmeticEnd(chars: string, open: number): number | undefined {
  for (let k = open, depth = 0; k < chars.length && k - open < 1_024; k++) {
    if (chars[k] === "(") depth++;
    else if (chars[k] === ")" && --depth === 0) return chars[k - 1] === ")" ? k + 1 : undefined;
    else if (/["'`\n;]/.test(chars[k]!)) return undefined;
  }
  return undefined;
}

// What the readings of one script share. `budget`: the characters that may still be read, over every text and every second reading
// together. `ansi`: whether the shell knows `$'...'`. `opaque`: functions whose body is not read as commands of their own.
interface Reading { budget: number; ansi: boolean; opaque: Set<string> }

// The commands of a text. A command that no shell runs, because a mark in it has no close, is read again with that mark (for a
// quote mark, the first of its kind in the command) taken as a character. `bodies`: its here-documents, each kept once by its place.
function readCommands(text: Text, reading: Reading, nesting = NESTING_MAX, bodies = new Map<number, Text>()): Command[] {
  const commands: Command[] = [];
  if (nesting <= 0) return commands;
  const literal = new Set<number>();
  let from = 0;
  for (let tries = 0; tries <= REREAD_MAX; tries++) {
    reading.budget -= text.chars.length - from;
    if (reading.budget < 0) break;
    const reader = new ShellReader(text, literal, from, reading, bodies);
    const again = reader.read();
    for (const command of reader.commands) commands.push(command);
    if (again === undefined || literal.has(again.literal)) break;
    from = again.from;
    literal.add(again.literal);
  }
  return commands;
}

const words = (list: string): Set<string> => new Set(list.split(" "));
const SHELLS = words("sh bash dash ash zsh ksh fish");
const ENVIRONMENT = words("env export declare typeset local readonly cross-env setenv");
// Commands that take one simple command behind their own options. `valued`: the options that take the next word. `operands`: the
// words before that command. `dashes`: a `--` stands in front of it. `whole`: short options are not joined (`-Hu` is one name).
interface Prefix { valued: string; operands?: number; dashes?: true; whole?: true }
const PREFIXES = new Map(Object.entries<Prefix>({
  sudo: { valued: "-u -g -h -p -C -T -U -r -t -D -R --user --group --host --prompt --chdir --other-user --role --type --chroot" },
  doas: { valued: "-u -C" }, env: { valued: "-u -C --unset --chdir" }, exec: { valued: "-a" }, command: { valued: "" }, builtin: { valued: "" },
  nohup: { valued: "" }, time: { valued: "-f -o --format --output" }, timeout: { valued: "-k -s --kill-after --signal", operands: 1 },
  gtimeout: { valued: "-k -s --kill-after --signal", operands: 1 }, nice: { valued: "-n --adjustment" }, ionice: { valued: "-c -n --class --classdata" },
  stdbuf: { valued: "-i -o -e --input --output --error" }, xargs: { valued: "-n -P -I -L -s -d -E -a --max-args --max-procs --replace --max-lines --delimiter --arg-file" },
  setsid: { valued: "" }, chronic: { valued: "" }, unbuffer: { valued: "" }, winpty: { valued: "" }, busybox: { valued: "" }, fakeroot: { valued: "-l -s -i -b --lib --faked" },
  "cross-env": { valued: "", whole: true }, dotenv: { valued: "-e -v -p", whole: true }, gosu: { valued: "", operands: 1 }, "su-exec": { valued: "", operands: 1 }, chroot: { valued: "", operands: 1 },
  flock: { valued: "-w -E --timeout --conflict-exit-code", operands: 1 }, runuser: { valued: "-u -g -G --user --group --supp-group" },
  setpriv: { valued: "--reuid --regid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig --selinux-label --apparmor-profile" },
  "systemd-run": { valued: "-p -u -E -H -M --property --unit --setenv --host --machine --slice --uid --gid --description --working-directory" },
  strace: { valued: "-o -e -p -s -u -E -P -a -O -S -b -I -X" }, ltrace: { valued: "-o -e -p -s -u -a -l -n -x" }, tini: { valued: "-p -e" }, "dumb-init": { valued: "-r --rewrite" },
  taskset: { valued: "", operands: 1 }, numactl: { valued: "-N -m -C -i -p" }, "wait-for-it": { valued: "", dashes: true }, "wait-for-it.sh": { valued: "", dashes: true }, dockerize: { valued: "-wait -timeout -template -stdout -stderr -env -wait-retry-interval", whole: true },
  dotenvx: { valued: "-f -e -fk", operands: 1, dashes: true, whole: true }, doppler: { valued: "-p -c -t", operands: 1, dashes: true }, op: { valued: "", operands: 1, dashes: true }, infisical: { valued: "", operands: 1, dashes: true },
}).map(([name, { valued, ...rest }]) => [name, { valued: words(valued), ...rest }] as const));
// Package runners, whose options come before the program or, in front of `--`, before and after its name.
const PACKAGE_RUNNERS = words("npx bunx pnpx npm pnpm yarn");
const PACKAGE_VALUED = words("-p --package -w --workspace --prefix --registry --userconfig --cache --loglevel -F --filter -C --dir --cwd");
// Commands whose `-p` is a password. MySQL's own takes it attached; a plain word after a blank there is a database name.
const MYSQL = /^(?:mysql(?:dump|admin|import|show|check|slap|pump)?|mariadb(?:-dump|-admin|-import)?)$/;
const PASSWORD_CLIENTS = words("sshpass mongo mongosh mongodump mongorestore mongoexport mongoimport mongostat mongotop mongofiles twine npm-cli-login oras");
const LOGIN_CLIENTS = words("docker podman nerdctl buildah skopeo oc cf az expo expo-cli eas crane gcrane krane helm regctl");
const CONTAINERS = words("docker podman nerdctl docker-compose podman-compose kubectl oc buildah");
const CONTAINER_SWITCH = /^(?:-[ditTPq]+|--(?:rm|init|privileged|publish-all|read-only|detach|interactive|tty|stdin|no-healthcheck|no-deps|service-ports|build|quiet|quiet-pull|no-TTY|tls|tlsverify|debug|command)|--[\w-]+=.*|-[ditTPq]*[^\W\d_ditTPq].+)$/; // or an option with its value in the same word
const SHELL_VALUED = words("-o +o");
const REPEAT_VALUED = words("-n -j --interval --jobs");
const SSHPASS_VALUED = words("-p -f -d -P");
const SSH_VALUED = words("-p -i -l -o -F -J -L -R -D -b -c -E -e -I -m -O -Q -S -W -w");
// Commands that are handed an address or an option as data, whatever it holds. For any other, a value that holds an operator of
// the shell may be a script it runs: it is hidden to that operator, or to where the shared redactor ends it.
const DATA_COMMANDS = words("git npm yarn pnpm bun curl wget http https psql pg_dump pg_restore pg_isready createdb dropdb redis-cli mongo mongosh mongodump mongorestore prisma knex sequelize typeorm drizzle-kit dbmate flyway liquibase goose sqlx diesel wait-on docker podman");
// Commands that run a text or a file they are given, and commands that write their arguments out, for a shell perhaps.
const RUNNERS = new Set([...SHELLS, ...words("eval ssh su watch parallel cross-env-shell concurrently npm-run-all run-p run-s trap find node ts-node tsx bun deno perl ruby php . source")]);
const WRITERS = words("echo printf cat tee sed awk tr cut head tail read set local export declare typeset readonly getopts mapfile readarray for select let");
const TESTS = words("[ [[ test case return exit true false : shift cd");
// Ordinary programs with a `-p` or a path of their own.
const TOOLS = words("mkdir cp mv rm ls ln chmod chown touch install tsc grep make cargo go java tar rsync less ps top patch jest vitest webpack");

// A pipe, or a file that is written: what a command prints may be run.
const HANDED_ON = /(?<!\|)\|(?!\|)|>(?!&\d|[ \t]*\/dev\/(?:null|stderr|stdout)\b)/;
const STARTS_SHELL = /(?:^|[\s;&|(){}`"'!/])(?:eval|source|\.|(?:ba|da|z|k|a)?sh)(?=[\s"']|$)/;
const POSITIONAL = /\$(?:[@*1-9]|\{(?:[!#]?[@*1-9]|!|BASH_ARG))/;
const PASSWORD_NAME = /(?:password|passwd|passphrase|secret|token|(?:api|access|secret|private|auth)[-_]?key|(?:^|[-_.\]])(?:pass|pwd))$/i;
const PASSWORD_SWITCH = /^(?:no|skip|without|with|ask|prompt|require|use)[-_]/i; // `--no-password db`
const isPasswordName = (name: string): boolean => name.length <= 128 && (PASSWORD_NAME.test(name) || /[a-z\d](?:Pass|Pwd)$/.test(name)) && !PASSWORD_SWITCH.test(name) && !/^(?:old)?pwd$/i.test(name);
const isPasswordFlag = (name: string): boolean => /^pwd$/i.test(name) || isPasswordName(name);
const DATABASE = /^["'\\]*(?:postgres(?:ql)?|mysql2?|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb)(?:\+\w+)?:\/\//i;
const ADDRESS = /^["'\\]*(?:[^\s:=/@"'\\]{1,128}@)?[a-z][a-z0-9+.-]{0,30}:\/\//i;
const PLAIN_VALUE = /^(?:true|false|yes|no|on|off|null|none|\d+|%[sqd])$/i;
const PUBLIC_HEADER = /^(?:accept(?:-\w+)?|cache-control|connection|content-\w+|host|origin|pragma|range|referer|user-agent|x-github-api-version|x-request-id|x-requested-with)$/i;
const OPERATORS = /[;|&()<>`\n]/g;
const MARKER = "[REDACTED]";

const programOf = (word: Word | undefined): string => (word === undefined || word.kinds.includes(SUBSTITUTION) ? "" : word.chars.slice(word.chars.lastIndexOf("/") + 1).replace(/\.(?:exe|cmd)$/i, ""));
const isClient = (program: string): boolean => MYSQL.test(program) || PASSWORD_CLIENTS.has(program);
const isKnown = (program: string): boolean => isClient(program) || [SHELLS, PREFIXES, RUNNERS, WRITERS, TOOLS, DATA_COMMANDS, CONTAINERS, PACKAGE_RUNNERS].some((set) => set.has(program));
// A password by its look: small letters, capitals and digits, and no path or file name.
const looksSecret = (value: string): boolean => /\d/.test(value) && /[a-z]/.test(value) && /[A-Z]/.test(value) && !/^(?:\.{0,2}\/|~)|\.\w{1,4}$/.test(value);

// What a function or an alias of the script does with its arguments: `reads` them as a program known to take them as data (or
// not at all), `passes` them to a program that is not known, or `runs` them, which is also the answer when it cannot be told.
type Use = "reads" | "passes" | "runs";

class ValueFinder {
  readonly spans: Span[] = [];
  private behind = 0; // how many commands the one that is read stands behind (`sudo env mysql`)
  private handed = false; // a second shell reads the words, or may, and it acts on an operator in one
  private unsure = false; // the command that takes the words is not known
  private startsShell: boolean; // whether anything in the script can run a text
  private readonly referenced: Set<string>;
  private readonly functions = new Map<string, Command[]>();
  private readonly aliases = new Map<string, Word>();
  private readonly variables = new Map<string, Word | undefined>(); // undefined: given more than one value
  private readonly uses = new Map<string, Use>();
  private readonly ends = new Map<string, number>(); // sharedEnd's answers

  constructor(script: string, private readonly reading: Reading) {
    this.startsShell = STARTS_SHELL.test(script) || HANDED_ON.test(script);
    this.referenced = new Set([...script.matchAll(/\$\{?[!#]?([A-Za-z_]\w*)/g)].map((name) => name[1]!));
  }

  text(text: Text, depth: number, shown: boolean): void {
    if (depth > TEXT_DEPTH_MAX) return;
    const bodies = new Map<number, Text>();
    const commands = readCommands(text, this.reading, NESTING_MAX, bodies);
    for (const command of commands) this.define(command);
    for (const { words: list } of commands) {
      const at = this.unwrap(list, 0);
      if (at !== undefined && list[at]!.kinds[0] === EXPANSION) this.startsShell = true; // `$NAME` in a command's place runs its value
    }
    // What a function prints can be captured and run (`eval "$(f)"`), so only what the script itself prints is known to be shown.
    for (const command of commands) this.command(command.words, 0, depth, shown && command.shown && command.owner === undefined);
    // A here-document can be a script that a shell reads, here or behind a pipe or a file.
    for (const body of bodies.values()) this.text(body, depth + 1, false);
  }

  // The names a command of the script gives a meaning to.
  private define(command: Command): void {
    if (command.owner !== undefined) {
      const body = this.functions.get(command.owner);
      if (body === undefined) this.functions.set(command.owner, [command]);
      else body.push(command);
    }
    const program = programOf(command.words[0]);
    for (const word of command.words) {
      const name = /^([^\s=]{1,128})=/.exec(word.chars)?.[1];
      if (name === undefined && program !== "alias" && !ENVIRONMENT.has(program)) break;
      if (name === undefined) continue;
      const value = part(word, name.length + 1);
      if (program === "alias") this.aliases.set(name, value);
      else this.variables.set(name, this.variables.has(name) ? undefined : value);
    }
  }

  // Where the first operator of the shell stands in `word` from `start` on, or `end`. `lines`: a line break is none.
  private operatorAt(word: Word, start: number, end: number, lines: boolean): number {
    OPERATORS.lastIndex = start;
    for (let found = OPERATORS.exec(word.chars); found !== null && found.index < end; found = OPERATORS.exec(word.chars)) if (word.kinds[found.index] === LITERAL && !(lines && found[0] === "\n")) return found.index;
    return end;
  }

  // Where the shared redactor ends the value that starts at `start` of `word`, handed to a command behind `lead`; `start` when it hides none.
  private sharedEnd(word: Word, start: number, lead: string): number {
    const value = word.chars;
    const mark = value.includes("'") ? '"' : "'";
    if (mark === '"' && /["$`\\]/.test(value)) return start;
    const text = `x ${lead}${mark}${value}${mark}`;
    const key = `${start} ${text}`;
    const known = this.ends.get(key);
    if (known !== undefined) return known;
    const from = text.length - 1 - value.length;
    const same = (s: string): string => s.replaceAll("#", "?"); // the redactor writes a query's `#` so
    const plain = same(text);
    let end = start;
    let at = 0;
    const pieces = same(redactSecrets(text)).split(MARKER);
    for (const [i, piece] of pieces.entries()) {
      const next = i > 0 && i === pieces.length - 1 && plain.endsWith(piece) ? plain.length - piece.length : plain.indexOf(piece, at);
      if (next < 0 || (i === 0 && next !== 0) || at > from + start) break;
      if (i > 0 && next > from + start) end = Math.min(next - from, value.length);
      at = next + piece.length;
    }
    this.ends.set(key, end);
    return end;
  }

  // Hides `word` from `start` to `end`: all but its substitutions, when anything in it is a literal. Where what takes the word may
  // run it, no further than the first operator, or the shared redactor. `named`: a password flag or key stands before it, so a line break
  // is part of it unless a second shell reads the words, as the shared redactor has it (GitLab #4073).
  private hide(word: Word, start: number, to = word.chars.length, lead = "", named = false): void {
    let end = to;
    if (PLAIN_VALUE.test(word.chars.slice(start, end)) || word.chars.startsWith(MARKER.slice(0, -1), start)) return;
    if (this.handed || this.unsure) {
      const operator = this.operatorAt(word, start, end, named && !this.handed);
      if (operator < end) end = this.handed ? operator : Math.max(operator, Math.min(end, this.sharedEnd(word, start, lead)));
      while (end > start && end < to && /\s/.test(word.chars[end - 1]!)) end--;
    }
    const literal = (a: number, b: number): boolean => {
      for (let k = a; k < b; k++) if (word.kinds[k] === LITERAL && /[^\s\\"'/:]/.test(word.chars[k]!)) return true;
      return false;
    };
    for (let a = start; a < end;) {
      let b = a;
      while (b < end && word.kinds[b] !== SUBSTITUTION) b++;
      if (literal(a, b)) this.spans.push([word.from[a]!, word.to[b - 1]!]);
      a = b + 1;
    }
  }

  // The login of an address that `word` holds from `start` on, and the values of its query that a password's name stands before.
  private address(word: Word, start: number, git: boolean): void {
    const text = word.chars.slice(start);
    const lead = ADDRESS.exec(text)?.[0].length;
    if (lead === undefined) return;
    const authority = lead + (/[/?#]/.exec(text.slice(lead))?.index ?? text.length - lead);
    // An `@` behind the host is one of the path, except where such an address has none: a repository's, a database's.
    const inAuthority = text.lastIndexOf("@", authority - 1);
    const whole = git || !/^(?:[^/]*@)?(?:https?|wss?|git\+)/i.test(text);
    const at = inAuthority > lead && !(whole && !/[?#]/.test(text.slice(inAuthority, text.lastIndexOf("@")))) ? inAuthority : text.lastIndexOf("@");
    let hidden = false;
    if (at > lead) {
      const login = text.slice(lead, at);
      const colon = login.indexOf(":");
      const port = /^([^:/]*):(?:\d{1,5}|\$\w+|\$\{\w+\})(?=[/\s?#])/.exec(login);
      // Behind a port an `@` belongs to the path (`http://reg:4873/foo@1.2.3`), unless a host's name follows it and none comes first.
      const host = /^[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}(?:[:/]|$)/i.test(text.slice(at + 1));
      const isPath = port !== null && (!host || /[?#]/.test(login) || /[$]|^localhost$/.test(port[1]!) || (port[1]!.includes(".") && !git));
      const named = colon >= 0 && !/[/?#\s]/.test(login.slice(0, colon));
      // Without a colon, a repository's address with a token alone as its login (`https://ab/cd@host.example/r.git`).
      hidden = named ? !isPath && !/^localhost:/i.test(login) : git && colon < 0 && /^[^./]+\/[^/]+$/.test(login) && host;
      if (hidden) this.hide(word, start + lead, start + at);
    }
    const query = text.indexOf("?", hidden ? at : lead);
    if (query < 0) return;
    for (const pair of text.slice(query).matchAll(/[?&]([\w.[\]-]{1,128})=([^&]*)/g)) {
      const from = query + pair.index + pair[0].length - pair[2]!.length;
      if (isPasswordFlag(pair[1]!)) this.hide(word, start + from, start + from + pair[2]!.length);
    }
  }

  // An address that ends inside its login, because a blank or an operator in the password ended the word: the login up to there, and up to
  // the `@` in the next word. What an operator starts is a command and prints.
  private brokenAddress(list: readonly Word[], i: number, start: number, git: boolean): void {
    const word = list[i]!;
    const text = word.chars.slice(start);
    const login = /^["'\\]*[a-z][a-z0-9+.-]{0,30}:\/\/(?=[^\s:/?#@]+:(?!\W{0,3}port\b|\d{1,5}(?:[/?#]|$)|\$)[^@]+$)/i.exec(text)?.[0].length;
    if (login === undefined || /^localhost:/i.test(text.slice(login))) return;
    const end = list[i + 1]?.chars.lastIndexOf("@") ?? -1;
    if (end > 0) this.hide(list[i + 1]!, 0, end);
    if (end > 0 || DATABASE.test(text) || /^["'\\]*git\+/.test(text) || git) this.hide(word, start + login);
  }

  // Whether the script uses the variable again and may run what it holds.
  private runsLater(name: string): boolean {
    return this.startsShell && this.referenced.has(name);
  }

  // `NAME=value`, as the shell, env or a container takes it. False when `word` is none. A value the script uses again and may run
  // (`X_PWD=./x.sh; $X_PWD`) is left to the row's other rules, but for the login of an address, to its first operator.
  private assignment(written: Word): boolean {
    const word = unmarked(written);
    const name = /^([A-Za-z_][\w.]*)\+?=/.exec(word.chars);
    if (name === null) return false;
    const was = [this.handed, this.unsure] as const;
    const used = this.runsLater(name[1]!);
    [this.handed, this.unsure] = [this.handed || used, false];
    if (isPasswordName(name[1]!) && !used) this.hide(word, name[0].length);
    this.address(word, name[0].length, false);
    [this.handed, this.unsure] = was;
    return true;
  }

  private joined(list: readonly Word[]): Text {
    const out: Text = { chars: "", from: [], to: [], kinds: [] };
    for (const word of list) {
      if (out.chars !== "") {
        out.chars += " ";
        out.from.push(word.from[0] ?? 0);
        out.to.push(word.from[0] ?? 0);
        out.kinds.push(LITERAL);
      }
      out.chars += word.chars;
      for (const at of word.from) out.from.push(at);
      for (const at of word.to) out.to.push(at);
      for (const kind of word.kinds) out.kinds.push(kind);
    }
    return out;
  }

  // Where the words of a command start behind the options in front of it. In joined short options (`-Hu root`) the first that takes a
  // value takes the rest of the word, or the next one.
  private skipOptions(list: readonly Word[], at: number, valued?: ReadonlySet<string>, whole = false): number {
    let i = at;
    while (i < list.length && /^[-+]./.test(list[i]!.chars)) {
      const option = list[i++]!.chars;
      if (option === "--") break;
      if (valued === undefined) continue;
      if (whole || /^(?:--|\+)/.test(option)) {
        if (valued.has(option)) i++;
        continue;
      }
      for (let k = 1; k < option.length; k++) {
        if (!valued.has(`-${option[k]!}`)) continue;
        if (k === option.length - 1) i++;
        break;
      }
    }
    return i;
  }

  // The index of the command that the prefix `program` starts, whose own words begin at `args`.
  private behindPrefix(list: readonly Word[], args: number, { valued, operands = 0, dashes, whole }: Omit<Prefix, "valued"> & { valued: ReadonlySet<string> }): number {
    const dash = dashes === true ? list.findIndex((word, k) => k >= args && word.chars === "--") : -1;
    return dash >= 0 ? dash + 1 : this.skipOptions(list, args, valued, whole) + operands;
  }

  // The index of the program a package runner starts, or of the text its `-c` hands to a shell. Undefined for its other commands.
  private behindRunner(list: readonly Word[], program: string, args: number): { at: number; text: boolean } | undefined {
    let i = args;
    if (!/^(?:npx|bunx|pnpx)$/.test(program)) {
      i = this.skipOptions(list, args, PACKAGE_VALUED, true);
      if (!/^(?:exec|dlx|x)$/.test(list[i]?.chars ?? "")) return undefined;
      i++;
    }
    const end = this.skipOptions(list, i, PACKAGE_VALUED, true);
    for (let k = i; k < end; k++) if (/^(?:-c|--call|--shell-mode)$/.test(list[k]!.chars)) return { at: k + 1, text: true };
    // The word behind an option that is not listed can be its value: then the program is the one behind `--`.
    const dash = /^--./.test(list[end - 1]?.chars ?? "") && end > i ? list.findIndex((word, k) => k >= end && word.chars === "--") : -1;
    return { at: dash >= 0 ? dash + 1 : end, text: false };
  }

  // `docker run ... image command`, `docker exec ... container command`, `kubectl exec pod -- command`. `at`: the command, if it is
  // given; `own`: the image's own program, when only arguments are given. Undefined for any other call.
  private inContainer(list: readonly Word[], program: string, args: number): { at: number | undefined; own: string; environment: Word[] } | undefined {
    let i = args;
    let verb = "";
    let composed = program.endsWith("-compose");
    for (; i < list.length && verb === ""; i++) {
      const text = list[i]!.chars;
      if (text === "compose") composed = true;
      else if (text === "exec" || text === "run" || text === "create") verb = text;
      else if (!text.startsWith("-")) return undefined;
      else if (!CONTAINER_SWITCH.test(text)) i++;
    }
    if (verb === "") return undefined;
    const environment: Word[] = [];
    let image: Word | undefined;
    const options = (): void => {
      for (; i < list.length && list[i]!.chars.startsWith("-") && list[i]!.chars !== "--"; i++) {
        const option = list[i]!.chars;
        const attached = /^(?:--env=|-e(?=[A-Za-z_]))/.exec(option);
        const program = /^--(?:entrypoint|image)(=?)/.exec(option);
        if (attached !== null) environment.push(part(list[i]!, attached[0].length));
        if (program?.[1] === "=") image = part(list[i]!, program[0].length);
        if (attached !== null || CONTAINER_SWITCH.test(option)) continue;
        i++;
        if (i < list.length && (option === "-e" || option === "--env")) environment.push(list[i]!);
        if (program !== null) image = list[i];
      }
    };
    options();
    const name = list[i++];
    const kube = program === "kubectl" || program === "oc";
    if (kube) options(); // a pod's options can stand behind its name
    if (list[i]?.chars === "--") i++;
    else if (kube && verb === "run") return { at: undefined, own: "", environment };
    if (name === undefined || i >= list.length) return { at: undefined, own: "", environment };
    if (!list[i]!.chars.startsWith("-")) return { at: image !== undefined && !kube ? undefined : i, own: "", environment };
    // The container of `exec`, a compose service and a buildah container have names of their own, which say nothing of the program.
    const named = kube ? image : image ?? (verb === "exec" || composed || program === "buildah" ? undefined : name);
    return { at: undefined, own: programOf(named).replace(/[:@].*$/, ""), environment };
  }

  // The program of a command, behind what starts it. Undefined when there is none to be read.
  private unwrap(list: readonly Word[], at: number): number | undefined {
    let i = at;
    for (let steps = 0; steps < NESTING_MAX && i < list.length; steps++) {
      while (i < list.length && /^[A-Za-z_]\w*\+?=/.test(list[i]!.chars)) i++;
      if (i >= list.length) return undefined;
      const program = programOf(list[i]);
      const prefix = PREFIXES.get(program);
      if (prefix !== undefined) i = this.behindPrefix(list, i + 1, prefix);
      else {
        const container = CONTAINERS.has(program) ? this.inContainer(list, program, i + 1) : undefined;
        const runner = PACKAGE_RUNNERS.has(program) ? this.behindRunner(list, program, i + 1) : undefined;
        if (container === undefined && (runner === undefined || runner.text)) return i;
        const next = container === undefined ? runner!.at : container.at;
        if (next === undefined) return undefined;
        i = next;
      }
    }
    return undefined;
  }

  // The words a variable in a command's place stands for (`MYSQL="docker exec db mysql"; $MYSQL -p ab`), when the script gives it one
  // plain value.
  private valueOf(word: Word): Word[] | undefined {
    const name = /^\$(?:(\w+)|\{(\w+)\})$/.exec(word.chars);
    const value = name === null || word.kinds[0] !== EXPANSION ? undefined : this.variables.get(name[1] ?? name[2]!);
    if (value === undefined || !/^[\w./:@=-]+(?: [\w./:@=-]+)*$/.test(value.chars) || value.kinds.some((kind) => kind !== LITERAL)) return undefined;
    const out: Word[] = [];
    for (let k = 0; k < value.chars.length;) {
      const end = value.chars.indexOf(" ", k);
      const stop = end < 0 ? value.chars.length : end;
      out.push({ ...slice(value, k, stop), bare: value.bare.slice(k, stop).fill(true) });
      k = stop + 1;
    }
    return out;
  }

  private use(name: string): Use | undefined {
    const known = this.uses.get(name);
    if (known !== undefined) return known;
    if (this.reading.opaque.has(name)) return "runs";
    const body = this.functions.get(name);
    const alias = this.aliases.get(name);
    if (body === undefined && alias === undefined) return undefined;
    this.uses.set(name, "runs"); // while it is read, for one that calls itself through another
    const given = (body ?? []).filter(({ words: list }) => (list.length === 2 && list[0]!.chars === "for") || list.some((word) => POSITIONAL.test(word.chars)));
    const expanded = alias === undefined ? undefined : readCommands(alias, this.reading);
    const uses = given.map((command) => this.useBy(command.words, name));
    if (expanded !== undefined) uses.push(expanded.length === 1 ? this.useBy(expanded[0]!.words, name) : "runs");
    const answer: Use = uses.includes("runs") ? "runs" : uses.includes("passes") ? "passes" : "reads";
    this.uses.set(name, answer);
    return answer;
  }

  // What a command does with an argument it is given.
  private useBy(list: readonly Word[], name: string, steps = 0): Use {
    let first = 0;
    for (; /^[A-Za-z_]\w*\+?=/.test(list[first]?.chars ?? ""); first++) if (POSITIONAL.test(list[first]!.chars)) return "runs"; // kept in a variable, from where it can reach a shell
    const at = this.unwrap(list, 0);
    if (at === undefined) return "runs";
    const program = programOf(list[at]);
    if (list[at]!.kinds.some((kind) => kind !== LITERAL)) {
      const value = steps > 3 ? undefined : this.valueOf(list[at]!);
      return value === undefined ? "runs" : this.useBy([...value, ...list.slice(at + 1)], name, steps + 1);
    }
    if (TESTS.has(program)) return "reads";
    if (program === "" || RUNNERS.has(program) || WRITERS.has(program)) return "runs";
    if (program !== name && at === first) { // behind `command`, sudo and the like a name is the program's, not the function's
      const own = this.use(program);
      if (own !== undefined) return own;
    }
    return isClient(program) || DATA_COMMANDS.has(program) || LOGIN_CLIENTS.has(program) ? "reads" : "passes";
  }

  // One simple command, from its word `at` on.
  private command(list: readonly Word[], at: number, depth: number, shown: boolean): void {
    if (this.behind >= NESTING_MAX) return;
    this.behind++;
    this.simple(list, at, depth, shown);
    this.behind--;
  }

  private simple(list: readonly Word[], at: number, depth: number, shown: boolean): void {
    let i = at;
    while (i < list.length && this.assignment(list[i]!)) i++;
    const first = list[i]?.chars ?? "";
    if (first.includes("://")) this.address(list[i]!, 0, false); // one name of a program, whatever is in it
    if (/^[\w.-]+:$/.test(first)) return this.values(list, i, "", false);
    const program = programOf(list[i]);
    const args = i + 1;
    const own = program === "" ? undefined : this.use(program);
    if (own === "runs") return this.addresses(list, args);
    if (own !== undefined) return this.values(list, args, own === "reads" ? program : "", own === "reads" && (isClient(program) || this.login(list, i)));
    const stands = i < list.length ? this.valueOf(list[i]!) : undefined;
    if (stands !== undefined) return this.command([...stands, ...list.slice(args)], 0, depth, shown);
    const script = (from: number, to = list.length): void => {
      this.text(this.joined(list.slice(from, to)), depth + 1, shown);
      // A blank in a word ends the value there, and what follows is one more argument, no command.
      if (to < list.length || to - from < 2 || this.handed) return;
      this.handed = true;
      this.command(list, from, depth, shown);
      this.handed = false;
    };
    if (SHELLS.has(program) || program === "su" || (program === "runuser" && list.some((word) => /^(?:-c|--command(?:=.*)?)$/.test(word.chars)))) return this.shell(list, args, SHELLS.has(program), depth, shown);
    if (program === "eval" || program === "cross-env-shell") return script(args);
    if (program === "ssh") return script(this.skipOptions(list, args, SSH_VALUED) + 1);
    if (program === "watch" || program === "parallel") return script(this.skipOptions(list, args, REPEAT_VALUED));
    if (program === "trap") return script(args, args + 1);
    if (program === "concurrently" || program === "npm-run-all" || program === "run-p" || program === "run-s") {
      for (let k = args; k < list.length; k++) if (!list[k]!.chars.startsWith("-")) script(k, k + 1);
      return;
    }
    if (program === "echo" || program === "printf") {
      const from = this.skipOptions(list, args);
      // What is only shown is no script; what goes to a command, a file or a variable may be one, with its written line breaks.
      return shown ? this.command(list, from, depth, shown) : this.text(withLineBreaks(this.joined(list.slice(from))), depth + 1, false);
    }
    if (program === "find") {
      for (let k = args; k < list.length; k++) {
        if (!/^-(?:exec|ok)(?:dir)?$/.test(list[k]!.chars)) continue;
        const end = list.findIndex((word, n) => n > k && /^[;+]$/.test(word.chars));
        this.command(list.slice(0, end < 0 ? list.length : end), k + 1, depth, shown);
        if (end < 0) return;
        k = end;
      }
      return;
    }
    const prefix = PREFIXES.get(program);
    if (prefix !== undefined && !(program === "command" && /^-[vV]/.test(list[args]?.chars ?? ""))) {
      for (let k = args; program === "env" && k < list.length && list[k]!.chars.startsWith("-"); k++) if (/^(?:-S|--split-string)$/.test(list[k]!.chars)) return script(k + 1, k + 2);
      return this.command(list, this.behindPrefix(list, args, prefix), depth, shown);
    }
    const runner = PACKAGE_RUNNERS.has(program) ? this.behindRunner(list, program, args) : undefined;
    if (runner !== undefined) return runner.text ? script(runner.at, runner.at + 1) : this.command(list, runner.at, depth, shown);
    const container = CONTAINERS.has(program) ? this.inContainer(list, program, args) : undefined;
    if (container !== undefined) {
      for (const word of container.environment) this.assignment(word);
      if (container.at !== undefined) this.command(list, container.at, depth, shown);
      else if (isClient(container.own)) this.values(list, args, container.own, true);
      return;
    }
    if (program === "sshpass") {
      const next = this.skipOptions(list, args, SSHPASS_VALUED);
      this.values(list.slice(0, next), args, program, true);
      return this.command(list, next, depth, shown);
    }
    if (ENVIRONMENT.has(program)) {
      for (let k = args; k < list.length; k++) this.assignment(list[k]!);
      return;
    }
    const known = isClient(program) || this.login(list, i);
    if (program !== "") this.values(list, args, program, known);
    if (!known && !DATA_COMMANDS.has(program) && !RUNNERS.has(program)) this.behindUnknown(list, args);
  }

  // A shell's command text. What follows it is no command but the text's `$0`, `$1` and so on: unless the text uses those, it is read on
  // behind the text, because quote marks that do not nest cut one text into several (`sh -c "git -C "a b" clone ..."`).
  private shell(list: readonly Word[], args: number, plain: boolean, depth: number, shown: boolean): void {
    for (let k = args; k < list.length; k++) {
      const option = list[k]!.chars;
      if (option.startsWith("--command=")) return this.text(part(list[k]!, 10), depth + 1, shown);
      if (/^-[a-z]*c$/i.test(option) || option === "--command") {
        const at = this.skipOptions(list, k + 1, SHELL_VALUED);
        if (at >= list.length) return;
        const alone = at + 1 >= list.length || !plain || /\$[\d@*{#]/.test(list[at]!.chars);
        return this.text(alone ? list[at]! : this.joined(list.slice(at)), depth + 1, shown);
      }
      if (plain && !/^[-+]/.test(option) && !/^[-+]o$/.test(list[k - 1]!.chars)) return;
    }
  }

  // Whether the command at `at` is a client's login: `docker -D login`, `helm registry login`.
  private login(list: readonly Word[], at: number): boolean {
    if (!LOGIN_CLIENTS.has(programOf(list[at]))) return false;
    for (let k = at + 1; k < Math.min(list.length, at + 12); k++) {
      const { chars } = list[k]!;
      if (chars === "login") return true;
      if (!/^(?:-.*|registry|auth)$/.test(chars) && !/^-/.test(list[k - 1]!.chars)) return false;
    }
    return false;
  }

  // Behind a command that is not known here, a client's own name starts a command of its own, up to the next name of a program. That
  // command may join its words into a text for a shell (`tmux new mysql ...`), so no value is hidden past an operator. The name can also be
  // the value of an option or a plain word (`foo -u mysql -p ./x.sh`), so there, and behind another plain word, only what looks like a
  // password is hidden.
  private behindUnknown(list: readonly Word[], args: number): void {
    const was = this.handed;
    this.handed = true;
    for (let k = args; k < list.length; k++) {
      const program = programOf(list[k]);
      const login = this.login(list, k);
      if (!login && (!list[k]!.bare.every(Boolean) || !(isClient(program) || DATA_COMMANDS.has(program) || ENVIRONMENT.has(program)))) continue;
      let end = k + 1;
      while (end < list.length && (!isKnown(programOf(list[end])) || !list[end]!.bare.every(Boolean) || /^-./.test(list[end - 1]!.chars))) end++;
      const doubted = /^-./.test(list[k - 1]!.chars) && !/^--$|=/.test(list[k - 1]!.chars);
      if (ENVIRONMENT.has(program)) for (let n = k + 1; n < end; n++) this.assignment(list[n]!);
      else this.values(list.slice(0, end), k + 1, program, login || isClient(program), login ? "certain" : doubted ? "doubted" : "found");
      k = end - 1;
    }
    this.handed = was;
  }

  // The addresses among the arguments of a function or alias that may run them, each to its first operator.
  private addresses(list: readonly Word[], from: number): void {
    const was = this.handed;
    this.handed = true;
    for (let k = from; k < list.length; k++) this.address(list[k]!, 0, false);
    this.handed = was;
  }

  // The values among the words of a command from `from` on, when it reads them itself.
  private values(list: readonly Word[], from: number, program: string, client: boolean, standing: "certain" | "found" | "doubted" = "certain"): void {
    const was = this.unsure;
    const git = program === "git";
    const trusted = DATA_COMMANDS.has(program) || client;
    const mysql = MYSQL.test(program);
    let doubted = standing === "doubted";
    this.unsure = !trusted;
    for (let i = from; i < list.length; i++) {
      const word = unmarked(list[i]!);
      const text = word.chars;
      const next = list[i + 1];
      const follows = next !== undefined && !next.chars.startsWith("-");
      if (!trusted && RUNS_VALUE.test(text)) {
        if (follows && !ADDRESS.test(next.chars)) i++;
        continue;
      }
      if (client && text === "-p") {
        const plain = mysql && /^[\w.-]+$/.test(next?.chars ?? "");
        if (follows && (plain || doubted ? looksSecret(next.chars) : standing === "certain" || !/^\.{1,2}\//.test(next.chars))) this.hide(next, 0);
        if (follows) i++;
        continue;
      }
      if (client && /^-p[^]/.test(text)) {
        const start = text[2] === "=" && !mysql ? 3 : 2;
        if (!doubted || looksSecret(text.slice(start))) this.hide(word, start);
        continue;
      }
      const user = /^(?:-[uUa]|--(?:user|proxy-user|auth)(?:=|$))/.exec(text);
      if (user !== null && /^(?:curl|https?)$/.test(program)) {
        const [value, start] = text === user[0] ? [next, 0] : [word, user[0].length];
        const colon = value?.chars.indexOf(":", start) ?? -1;
        if (colon >= 0) this.hide(value!, colon + 1);
        if (text === user[0]) i++;
        continue;
      }
      const header = /^(?:-H|--header(?:=|$))/.exec(text);
      if (header !== null && !git) {
        const [value, start] = text === header[0] ? [next, 0] : [word, header[0].length];
        if (value !== undefined) this.header(value, start, text === header[0] ? `${text} ` : "");
        if (text === header[0]) i++;
        continue;
      }
      const flag = /^--?([A-Za-z][\w.[\]-]{0,127})(=?)/.exec(text);
      if (flag !== null) {
        if (!trusted && flag[2] === "=" && RUNS_VALUE.test(text.slice(0, flag[0].length - 1))) continue;
        if (isPasswordFlag(flag[1]!) && text.length === flag[0].length && flag[2] === "") {
          if (text.startsWith("--") && follows) this.hide(list[++i]!, 0, undefined, `${text} `, true);
        } else if (isPasswordFlag(flag[1]!) && flag[2] === "=") this.hide(word, flag[0].length, undefined, "", true);
        else if (flag[2] === "=") this.address(word, flag[0].length, git);
        continue;
      }
      if (standing === "found" && !/^-/.test(list[i - 1]?.chars ?? "")) doubted = true;
      // A key written outside the quote marks of its value (`pwd="; ab"`), or in a word of its own (`password: "ab"`).
      const key = /^([\w.[\]-]{1,128})([=:])/.exec(text);
      if (key !== null && isPasswordFlag(key[1]!) && !this.runsLater(key[1]!) && !text.startsWith("//", key[0].length) && word.bare.slice(0, key[0].length).every(Boolean)) {
        if (text.length > key[0].length) this.hide(word, key[0].length, undefined, "", true);
        else if (key[2] === ":" && follows) this.hide(list[++i]!, 0, undefined, `${text} `, true);
        continue;
      }
      const start = key?.[2] === "=" ? key[0].length : 0;
      this.address(word, start, git);
      if (trusted || DATABASE.test(text.slice(start))) this.brokenAddress(list, i, start, git);
    }
    this.unsure = was;
  }

  private header(word: Word, start: number, lead: string): void {
    const header = /^([\w-]{1,128}):(?!\/\/)\s*(?:(?:bearer|basic|token|digest|negotiate)\s+)?/i.exec(word.chars.slice(start));
    if (header !== null && !PUBLIC_HEADER.test(header[1]!)) this.hide(word, start + header[0].length, undefined, lead);
  }
}

// An option whose value a command runs. Not asked of a known client or data command, where these letters mean other things.
const RUNS_VALUE = /^(?:-[cex]|--?(?:exec|eval|command|cmd|call|run|script|to-command|print|execute))$/;

const slice = ({ chars, from, to, kinds }: Text, start: number, end?: number): Text => ({ chars: chars.slice(start, end), from: from.slice(start, end), to: to.slice(start, end), kinds: kinds.slice(start, end) });
const part = (word: Word, start: number): Word => ({ ...slice(word, start), bare: word.bare.slice(start) });

// `word` without the quote marks in front of it that the shell takes as characters (`\"--password=ab\"`).
function unmarked(word: Word): Word {
  let marks = 0;
  while (/^["'\\$]$/.test(word.chars[marks] ?? "") && word.kinds[marks] === LITERAL) marks++;
  return marks === 0 ? word : part(word, marks);
}

// A text that echo or printf writes, its written `\n` a line break.
function withLineBreaks(text: Text): Text {
  const out: Text = { chars: "", from: [], to: [], kinds: [] };
  for (let k = 0; k < text.chars.length; k++) {
    const escape = text.chars[k] === "\\" && /[abcefnrtv0]/.test(text.chars[k + 1] ?? "");
    out.from.push(text.from[k]!);
    if (escape) k++;
    out.chars += escape ? "\n" : text.chars[k]!;
    out.to.push(text.to[k]!);
    out.kinds.push(text.kinds[k]!);
  }
  return out;
}

/** The places in `script` that hold a credential which a command of it takes as data. */
export function installScriptValues(script: string): Span[] {
  const from = Array.from({ length: script.length }, (_, i) => i);
  const text: Text = { chars: script, from, to: from.map((i) => i + 1), kinds: from.map(() => LITERAL) };
  const read = (ansi: boolean): Span[] => {
    const finder = new ValueFinder(script, { budget: WORK_PER_CHARACTER * (script.length + 256), ansi, opaque: new Set() });
    finder.text(text, 0, !HANDED_ON.test(script));
    return finder.spans;
  };
  const spans = read(true);
  // An escaped apostrophe in `$'...'` ends the text in a shell that does not know the form: only what both readings hide is hidden.
  if (!/\$'(?:[^'\\]|\\[^])*\\'/.test(script)) return spans;
  const plain = new Uint8Array(script.length);
  for (const [a, b] of read(false)) plain.fill(1, a, b);
  const both: Span[] = [];
  for (const [a, b] of spans) {
    for (let k = a; k < b;) {
      const start = k;
      while (k < b && plain[k] === 1) k++;
      if (k > start) both.push([start, k]);
      else k++;
    }
  }
  return both;
}
