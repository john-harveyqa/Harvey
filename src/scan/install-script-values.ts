import { redactSecrets } from "../secret-redact.js";

// GitLab #4088: the credential values of an install script, found by reading the script as the shell does. Each word is known
// by the command that receives it, so a value is hidden only where that command takes it as data: `mysql -p "a/;./x.sh"` is one
// password, `mysql() { sh -c "$2"; }; mysql -p "a/;./x.sh"` runs a program. A text that a shell is handed (`sh -c`, `eval`,
// `ssh`, `echo ... | sh`) is read again as a script, so a command in it is never part of a value. Positions are those of the
// script as written. A command substitution inside a value is left out of it: the row is read to see what runs.
//
// Bounds, each of which leaves the rest of the script to the row's other rules: NESTING_MAX substitutions, brackets or commands
// that start one another (`sudo env ...`) inside each other, TEXT_DEPTH_MAX handed texts inside each other, and REREAD_MAX second readings of a command that the shell itself refuses (a quote mark or an
// opening with no close). Every reading is one pass over its text.
const NESTING_MAX = 24;
const TEXT_DEPTH_MAX = 4;
const REREAD_MAX = 8;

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
  readonly bodies: Text[] = [];
  constructor(private readonly text: Text, private readonly literal: ReadonlySet<number>, start: number) {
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
        if (/<<-?$/.test(redirect)) this.heredocs.push({ end: target.chars, tabs: redirect.endsWith("-"), literal: target.bare.includes(false) });
        continue;
      }
      const word = this.word();
      const plain = command.words.length === 0 && word.bare.every(Boolean) ? word.chars : "";
      if (plain === "{") bodies.push(this.owner);
      if (plain === "{" && defining !== undefined) this.owner = defining;
      if (plain === "{") defining = undefined;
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
      if (literal) this.bodies.push(slice(this.text, start, stop));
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
        this.bodies.push(body);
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

  // `$'...'`: a written escape is one character. Where a shell that does not know this form would end it elsewhere, nothing more is read.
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
      if (chars[k + 1] === "'") throw new Unread();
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
    if (outside && next === "'") return this.dollarQuoted(word);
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
      for (const command of readCommands(body, NESTING_MAX - this.nesting)) this.commands.push({ ...command, shown: false, owner: command.owner ?? this.owner });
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

// The commands of a text. A command that no shell runs, because a mark in it has no close, is read again with that mark (for a
// quote mark, the first of its kind in the command) taken as a character.
function readCommands(text: Text, nesting = NESTING_MAX, bodies: Text[] = []): Command[] {
  const commands: Command[] = [];
  if (nesting <= 0) return commands;
  const literal = new Set<number>();
  let from = 0;
  for (let tries = 0; tries <= REREAD_MAX; tries++) {
    const reader = new ShellReader(text, literal, from);
    const again = reader.read();
    commands.push(...reader.commands);
    bodies.push(...reader.bodies);
    if (again === undefined || literal.has(again.literal)) break;
    from = again.from;
    literal.add(again.literal);
  }
  return commands;
}

const words = (list: string): Set<string> => new Set(list.split(" "));
const SHELLS = words("sh bash dash ash zsh ksh fish");
const ENVIRONMENT = words("env export declare typeset local readonly cross-env setenv");
// Commands that take one simple command behind their own options, with the options that take a value and the words before it.
const PREFIXES = new Map(Object.entries<{ valued: string; operands?: number }>({
  sudo: { valued: "-u -g -h -p -C -T -U -r -t -D -R --user --group --host --prompt --chdir --other-user --role --type --chroot" },
  doas: { valued: "-u -C" }, env: { valued: "-u -C --unset --chdir" }, exec: { valued: "-a" }, command: { valued: "" }, builtin: { valued: "" },
  nohup: { valued: "" }, time: { valued: "-f -o --format --output" }, timeout: { valued: "-k -s --kill-after --signal", operands: 1 },
  gtimeout: { valued: "-k -s --kill-after --signal", operands: 1 }, nice: { valued: "-n --adjustment" }, ionice: { valued: "-c -n --class --classdata" },
  stdbuf: { valued: "-i -o -e --input --output --error" }, xargs: { valued: "-n -P -I -L -s -d -E -a --max-args --max-procs --replace --max-lines --delimiter --arg-file" },
  setsid: { valued: "" }, chronic: { valued: "" }, unbuffer: { valued: "" }, winpty: { valued: "" }, busybox: { valued: "" }, "cross-env": { valued: "" },
  gosu: { valued: "", operands: 1 }, "su-exec": { valued: "", operands: 1 }, chroot: { valued: "", operands: 1 }, npx: { valued: "-p --package" },
  bunx: { valued: "" }, pnpx: { valued: "" }, dotenv: { valued: "-e -v -p" }, flock: { valued: "-w -E --timeout", operands: 1 },
}).map(([name, { valued, operands }]) => [name, { valued: words(valued), operands }] as const));
// Commands whose `-p` is a password. MySQL's own takes it attached; a plain word after a blank there is a database name.
const MYSQL = /^(?:mysql(?:dump|admin|import|show|check|slap|pump)?|mariadb(?:-dump|-admin|-import)?)$/;
const PASSWORD_CLIENTS = words("sshpass mongo mongosh mongodump mongorestore mongoexport mongoimport mongostat mongotop mongofiles twine npm-cli-login oras");
const LOGIN_CLIENTS = words("docker podman nerdctl buildah skopeo oc cf az expo expo-cli eas crane gcrane krane helm regctl");
const CONTAINERS = words("docker podman nerdctl docker-compose podman-compose kubectl oc");
const CONTAINER_SWITCH = /^(?:-[ditTPq]+|--(?:rm|init|privileged|publish-all|read-only|detach|interactive|tty|stdin|no-healthcheck|no-deps|service-ports|build|quiet|quiet-pull|no-TTY|tls|tlsverify|debug)|--[\w-]+=.*)$/;
const SHELL_VALUED = words("-o +o");
const REPEAT_VALUED = words("-n -j --interval --jobs");
const SSHPASS_VALUED = words("-p -f -d -P");
const SSH_VALUED = words("-p -i -l -o -F -J -L -R -D -b -c -E -e -I -m -O -Q -S -W -w");
// Commands that are handed an address or an option as data, whatever it holds. For any other, a value that holds an operator of
// the shell may be a script it runs, and is hidden only where the shared redactor hides it.
const DATA_COMMANDS = words("git npm yarn pnpm bun curl wget http https psql pg_dump pg_restore pg_isready createdb dropdb redis-cli mongo mongosh mongodump mongorestore prisma knex sequelize typeorm drizzle-kit dbmate flyway liquibase goose sqlx diesel wait-on docker podman");

// A pipe, or a file that is written: what a command prints may be run.
const HANDED_ON = /(?<!\|)\|(?!\|)|>(?!&\d|[ \t]*\/dev\/(?:null|stderr|stdout)\b)/;
const PASSWORD_NAME = /(?:password|passwd|passphrase|secret|token|(?:api|access|secret|private|auth)[-_]?key|(?:^|[-_.\]])(?:pass|pwd))$/i;
const PASSWORD_SWITCH = /^(?:no|skip|without|with|ask|prompt|require|use)[-_]/i; // `--no-password db`
const isPasswordName = (name: string): boolean => name.length <= 128 && (PASSWORD_NAME.test(name) || /[a-z\d](?:Pass|Pwd)$/.test(name)) && !PASSWORD_SWITCH.test(name) && !/^(?:old)?pwd$/i.test(name);
const isPasswordFlag = (name: string): boolean => /^pwd$/i.test(name) || isPasswordName(name);
const ADDRESS_NAME = /(?:url|uri|dsn|database|db|registry|host|proxy|remote|origin|connection|connection-string)$/i;
// A database's address is data to any command.
const DATABASE = /^["'\\]*(?:postgres(?:ql)?|mysql2?|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb)(?:\+\w+)?:\/\//i;
const PLAIN_VALUE = /^(?:true|false|yes|no|on|off|null|none|\d+|%[sqd])$/i;
const PUBLIC_HEADER = /^(?:accept(?:-\w+)?|cache-control|connection|content-\w+|host|origin|pragma|range|referer|user-agent|x-github-api-version|x-request-id|x-requested-with)$/i;
const OPERATORS = /[;|&()<>`\n]/;

const programOf = (word: Word | undefined): string => (word === undefined || word.kinds.includes(SUBSTITUTION) ? "" : word.chars.slice(word.chars.lastIndexOf("/") + 1).replace(/\.(?:exe|cmd)$/i, ""));

class ValueFinder {
  readonly spans: Span[] = [];
  private behind = 0; // how many commands the one that is read stands behind (`sudo env mysql`)
  private wordsOnly = false; // a second shell reads the words, or may, and it acts on an operator in one
  private readonly functions = new Map<string, Command[]>();
  private readonly aliases = new Map<string, Word>();
  private readonly passes = new Map<string, "data" | "client" | "runs">();

  text(text: Text, depth: number, shown = true): void {
    if (depth > TEXT_DEPTH_MAX) return;
    const bodies: Text[] = [];
    const commands = readCommands(text, NESTING_MAX, bodies);
    for (const command of commands) {
      if (command.owner !== undefined) {
        const body = this.functions.get(command.owner);
        if (body === undefined) this.functions.set(command.owner, [command]);
        else body.push(command);
      }
      if (programOf(command.words[0]) === "alias") {
        for (const word of command.words.slice(1)) {
          const name = /^([^=]+)=/.exec(word.chars)?.[1];
          if (name !== undefined) this.aliases.set(name, part(word, name.length + 1));
        }
      }
    }
    for (const command of commands) this.command(command.words, 0, depth, shown && command.shown);
    // A here-document can be a script that a shell reads, here or behind a pipe or a file.
    for (const body of bodies) this.text(body, depth + 1, false);
  }

  // Hides `word` from `start` to `end`: all but its substitutions, when anything in it is a literal.
  private hide(word: Word, start: number, end = word.chars.length): void {
    const literal = (a: number, b: number): boolean => {
      for (let k = a; k < b; k++) if (word.kinds[k] === LITERAL && /[^\s\\"'/:]/.test(word.chars[k]!)) return true;
      return false;
    };
    if (this.wordsOnly && OPERATORS.test(word.chars.slice(start, end))) return;
    if (PLAIN_VALUE.test(word.chars.slice(start, end)) || word.chars.slice(start, end).startsWith("[REDACTED")) return;
    for (let a = start; a < end;) {
      let b = a;
      while (b < end && word.kinds[b] !== SUBSTITUTION) b++;
      if (literal(a, b)) this.spans.push([word.from[a]!, word.to[b - 1]!]);
      a = b + 1;
    }
  }

  // The login of an address that `word` holds from `start` on, and the values of its query that a password's name stands before.
  private address(word: Word, start: number, trusted: boolean, git: boolean): void {
    const text = word.chars.slice(start);
    const lead = /^["'\\]*(?:[^\s:=/@"'\\]{1,128}@)?[a-z][a-z0-9+.-]{0,30}:\/\//i.exec(text)?.[0].length;
    if (lead === undefined) return;
    let shared: string | undefined; // the address as the shared redactor prints it
    const data = trusted || DATABASE.test(text);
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
      if (named && !isPath && !/^localhost:/i.test(login) && (data || !OPERATORS.test(login) || (shared ??= redactSecrets(text)).startsWith(`${text.slice(0, lead)}[REDACTED]@`))) hidden = true;
      // A repository's address with a token alone as its login (`https://ab/cd@host.example/r.git`).
      else if (git && at > lead && colon < 0 && /^[^./]+\/[^/]+$/.test(login) && host) hidden = true;
      if (hidden) this.hide(word, start + lead, start + at);
    }
    const query = text.indexOf("?", hidden ? at : lead);
    if (query < 0) return;
    for (const pair of text.slice(query).matchAll(/[?&]([\w.[\]-]{1,128})=([^&]*)/g)) {
      const from = query + pair.index + pair[0].length - pair[2]!.length;
      if (isPasswordFlag(pair[1]!) && (data || !OPERATORS.test(pair[2]!) || !(shared ??= redactSecrets(text)).replaceAll(`${pair[1]!}=[REDACTED]`, "").includes(`${pair[1]!}=`))) this.hide(word, start + from, start + from + pair[2]!.length);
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

  // `NAME=value`, as the shell, env or a container takes it. False when `word` is none.
  private assignment(written: Word): boolean {
    const word = unmarked(written);
    const name = /^([A-Za-z_][\w.]*)\+?=/.exec(word.chars);
    if (name === null) return false;
    if (isPasswordName(name[1]!)) this.hide(word, name[0].length);
    this.address(word, name[0].length, true, false);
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

  // Where the words of a command start behind the options in front of it.
  private skipOptions(list: readonly Word[], at: number, valued?: ReadonlySet<string>): number {
    let i = at;
    while (i < list.length && /^-./.test(list[i]!.chars)) {
      const option = list[i++]!.chars;
      if (option === "--") break;
      if (valued?.has(option) === true) i++;
    }
    return i;
  }

  // What the script's own function or alias of this name does with its arguments: hands them to a client, to another command as
  // data, or runs them. A body that starts a shell, a program it does not name or another function of the script counts as running
  // them, whatever it hands on: a value can reach that through a variable.
  private redefined(name: string): "data" | "client" | "runs" | undefined {
    const known = this.passes.get(name);
    if (known !== undefined) return known;
    const body = this.functions.get(name);
    const alias = this.aliases.get(name);
    if (body === undefined && alias === undefined) return undefined;
    this.passes.set(name, "runs"); // while it is read, for one that calls itself through another
    const program = (command: readonly Word[]): string | undefined => {
      let i = 0;
      while (i < command.length && /^[A-Za-z_]\w*=/.test(command[i]!.chars)) i++;
      if (i === command.length) return "";
      for (let prefix = PREFIXES.get(programOf(command[i])); prefix !== undefined; prefix = PREFIXES.get(programOf(command[i]))) {
        i = this.skipOptions(command, i + 1, prefix.valued) + (prefix.operands ?? 0);
      }
      const word = command[i];
      const called = programOf(word);
      const unknown = word === undefined || word.kinds.some((kind) => kind !== LITERAL) || (RUNNERS.has(called) && called !== "echo" && called !== "printf") || CONTAINERS.has(called) || BUILTIN_RUNNERS.has(called);
      return unknown || (called !== name && this.redefined(called) !== undefined) ? undefined : called;
    };
    const expanded = alias === undefined ? [] : readCommands(alias);
    const called = [...(body ?? []), ...expanded].map((command) => program(command.words));
    const receivers = [...(body ?? []).filter(({ words: list }) => list.some((word) => /\$(?:[@*1-9]|\{[@*1-9])/.test(word.chars))), ...expanded].map((command) => program(command.words));
    const answer = called.includes(undefined) || (alias !== undefined && expanded.length !== 1) ? "runs" : receivers.length > 0 && receivers.every((one) => isClient(one!)) ? "client" : "data";
    this.passes.set(name, answer);
    return answer;
  }

  // One simple command, from its word `at` on. `found`: its client was found behind a command this reader does not know.
  private command(list: readonly Word[], at: number, depth: number, shown: boolean, found = false): void {
    if (this.behind >= NESTING_MAX) return;
    this.behind++;
    this.simple(list, at, depth, shown, found);
    this.behind--;
  }

  private simple(list: readonly Word[], at: number, depth: number, shown: boolean, found: boolean): void {
    let i = at;
    while (i < list.length && this.assignment(list[i]!)) i++;
    const first = list[i]?.chars ?? "";
    if (first.includes("://")) this.address(list[i]!, 0, true, false); // one name of a program, whatever is in it
    if (/^[\w.-]+:$/.test(first)) return this.values(list, i, "", false);
    const program = programOf(list[i]);
    const args = i + 1;
    if (program === "") return this.behindUnknown(list, args, depth, shown);
    const own = this.redefined(program);
    if (own === "runs") return;
    if (own === undefined) {
      const script = (from: number, to = list.length): void => {
        this.text(this.joined(list.slice(from, to)), depth + 1, shown);
        // A blank in a word ends the value there, and what follows is one more argument, no command.
        if (to < list.length || to - from < 2 || this.wordsOnly) return;
        this.wordsOnly = true;
        this.command(list, from, depth, shown);
        this.wordsOnly = false;
      };
      if (SHELLS.has(program) || program === "su") {
        for (let k = args; k < list.length; k++) {
          const option = list[k]!.chars;
          if (/^-[a-z]*c$/i.test(option) || option === "--command") {
            const next = this.skipOptions(list, k + 1, SHELL_VALUED);
            if (next < list.length) script(next, next + 1);
            return;
          }
          if (option.startsWith("--command=")) return this.text(part(list[k]!, 10), depth + 1, shown);
          if (program !== "su" && !/^[-+]/.test(option) && !/^[-+]o$/.test(list[k - 1]!.chars)) return;
        }
        return;
      }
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
      const prefix = PREFIXES.get(program);
      if (prefix !== undefined && !(program === "command" && /^-[vV]/.test(list[args]?.chars ?? ""))) {
        for (let k = args; k < list.length && list[k]!.chars.startsWith("-"); k++) {
          if ((program === "npx" && /^(?:-c|--call)$/.test(list[k]!.chars)) || (program === "env" && /^(?:-S|--split-string)$/.test(list[k]!.chars))) return script(k + 1, k + 2);
        }
        return this.command(list, this.skipOptions(list, args, prefix.valued) + (prefix.operands ?? 0), depth, shown);
      }
      if ((program === "pnpm" || program === "yarn" || program === "npm") && /^(?:exec|dlx|x)$/.test(list[args]?.chars ?? "")) return this.command(list, this.skipOptions(list, args + 1), depth, shown);
      if (CONTAINERS.has(program) && this.container(list, args, depth, shown)) return;
      if (program === "sshpass") {
        this.values(list, args, program, true);
        const next = this.skipOptions(list, args, SSHPASS_VALUED);
        if (next < list.length) this.command(list, next, depth, shown);
        return;
      }
      if (ENVIRONMENT.has(program)) {
        for (let k = args; k < list.length; k++) this.assignment(list[k]!);
        return;
      }
    }
    const login = LOGIN_CLIENTS.has(program) && list.slice(args, args + 12).some((word) => word.chars === "login");
    this.values(list, args, program, own !== "data" && (login || isClient(program)), found && !login);
    if (found || own !== undefined || login || isClient(program) || DATA_COMMANDS.has(program) || CONTAINERS.has(program) || RUNNERS.has(program)) return;
    this.behindUnknown(list, args, depth, shown);
  }

  // Behind a command that is not known here, a client's own name starts a command of its own. That command may join its words into a
  // text for a shell (`tmux new mysql ...`), so a value that holds an operator is left to the row's other rules.
  private behindUnknown(list: readonly Word[], args: number, depth: number, shown: boolean): void {
    const was = this.wordsOnly;
    for (let k = args; k < list.length; k++) {
      const program = programOf(list[k]);
      if ((isClient(program) || DATA_COMMANDS.has(program) || ENVIRONMENT.has(program)) && list[k]!.bare.every(Boolean)) {
        this.wordsOnly = true;
        this.command(list, k, depth, shown, true);
        this.wordsOnly = was;
        return;
      }
    }
  }

  // `docker run ... image command`, `docker exec ... container command`, `kubectl exec pod -- command`. False for any other call.
  private container(list: readonly Word[], args: number, depth: number, shown: boolean): boolean {
    let i = args;
    let verb = "";
    for (; i < list.length && verb === ""; i++) {
      const text = list[i]!.chars;
      if (text === "compose") continue;
      if (text === "exec" || text === "run" || text === "create") verb = text;
      else if (!text.startsWith("-")) return false;
      else if (!CONTAINER_SWITCH.test(text)) i++;
    }
    if (verb === "") return false;
    let entry: Word | undefined;
    for (; i < list.length && list[i]!.chars.startsWith("-"); i++) {
      const option = list[i]!.chars;
      const attached = /^(?:--env=|-e(?=[A-Za-z_]))/.exec(option);
      if (attached !== null) this.assignment(part(list[i]!, attached[0].length));
      if (option.startsWith("--entrypoint=")) entry = part(list[i]!, 13);
      if (attached !== null || option === "--" || CONTAINER_SWITCH.test(option)) continue;
      i++;
      if (i < list.length && (option === "-e" || option === "--env")) this.assignment(list[i]!);
      if (option === "--entrypoint") entry = list[i];
    }
    const image = list[i];
    i++;
    if (list[i]?.chars === "--") i++;
    if (image === undefined || i >= list.length) return true;
    // Arguments alone go to the image's own program.
    const own = programOf(entry ?? (list[i]!.chars.startsWith("-") ? image : undefined)).replace(/:.*$/, "");
    if (own === "") this.command(list, i, depth, shown);
    else if (isClient(own)) this.values(list, i, own, true);
    return true;
  }

  // The values among the words of a command from `from` on, when it reads them itself. `optionsOnly`: up to the first word that is no option.
  private values(list: readonly Word[], from: number, program: string, client: boolean, optionsOnly = false): void {
    const git = program === "git";
    const trusted = DATA_COMMANDS.has(program) || client;
    const mysql = MYSQL.test(program);
    for (let i = from; i < list.length; i++) {
      const word = unmarked(list[i]!);
      const text = word.chars;
      const next = list[i + 1];
      const follows = next !== undefined && !next.chars.startsWith("-");
      if (RUNS_VALUE.test(text)) {
        if (follows) i++;
        continue;
      }
      if (client && text === "-p") {
        if (follows && (!mysql || !/^[\w.-]+$/.test(next.chars) || /\d/.test(next.chars) && /[a-z]/.test(next.chars) && /[A-Z]/.test(next.chars))) this.hide(next, 0);
        if (follows) i++;
        continue;
      }
      if (client && /^-p[^]/.test(text)) {
        this.hide(word, text[2] === "=" && !mysql ? 3 : 2);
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
        if (value !== undefined) this.header(value, start);
        if (text === header[0]) i++;
        continue;
      }
      const flag = /^--?([A-Za-z][\w.[\]-]{0,127})(=?)/.exec(text);
      if (flag !== null) {
        if (flag[2] === "=" && RUNS_VALUE.test(text.slice(0, flag[0].length - 1))) continue;
        if (isPasswordFlag(flag[1]!) && text.length === flag[0].length && flag[2] === "") {
          if (text.startsWith("--") && follows) this.hide(list[++i]!, 0);
          else if (text.startsWith("--")) continue;
        } else if (isPasswordFlag(flag[1]!) && flag[2] === "=") this.hide(word, flag[0].length);
        else if (flag[2] === "=") this.address(word, flag[0].length, trusted || ADDRESS_NAME.test(flag[1]!), git);
        continue;
      }
      if (optionsOnly && client && !/^-/.test(list[i - 1]?.chars ?? "")) return;
      // A key written outside the quote marks of its value (`pwd="; ab"`), or in a word of its own (`password: "ab"`).
      const key = /^([\w.[\]-]{1,128})([=:])/.exec(text);
      if (key !== null && isPasswordFlag(key[1]!) && !text.startsWith("//", key[0].length) && word.bare.slice(0, key[0].length).every(Boolean)) {
        if (text.length > key[0].length) this.hide(word, key[0].length);
        else if (key[2] === ":" && follows) this.hide(list[++i]!, 0);
        continue;
      }
      const start = key?.[2] === "=" ? key[0].length : 0;
      this.address(word, start, trusted, git);
      if (trusted || DATABASE.test(text.slice(start))) this.brokenAddress(list, i, start, git);
    }
  }

  private header(word: Word, start: number): void {
    const header = /^([\w-]{1,128}):(?!\/\/)\s*(?:(?:bearer|basic|token|digest|negotiate)\s+)?/i.exec(word.chars.slice(start));
    if (header !== null && !PUBLIC_HEADER.test(header[1]!)) this.hide(word, start + header[0].length);
  }
}

const isClient = (program: string): boolean => MYSQL.test(program) || PASSWORD_CLIENTS.has(program);
const RUNNERS = new Set([...SHELLS, ...words("eval ssh su watch parallel cross-env-shell concurrently npm-run-all run-p run-s echo printf trap xargs find node ts-node tsx bun deno perl ruby php")]);
const BUILTIN_RUNNERS = words("set shift . source getopts read");
// An option whose value a command runs.
const RUNS_VALUE = /^--?(?:c|e|x|exec|eval|command|cmd|call|run|script|to-command|print|execute)$/i;

const slice = ({ chars, from, to, kinds }: Text, start: number, end?: number): Text => ({ chars: chars.slice(start, end), from: from.slice(start, end), to: to.slice(start, end), kinds: kinds.slice(start, end) });
const part = (word: Word, start: number): Word => ({ ...slice(word, start), bare: word.bare.slice(start) });

// `word` without the quote marks in front of it that the shell takes as characters (`\"--password=ab\"`).
const unmarked = (word: Word): Word => (/^["'\\]/.test(word.chars) ? part(word, /^["'\\]+/.exec(word.chars)![0].length) : word);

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
  const finder = new ValueFinder();
  finder.text({ chars: script, from, to: from.map((i) => i + 1), kinds: from.map(() => LITERAL) }, 0, !HANDED_ON.test(script));
  return finder.spans;
}
