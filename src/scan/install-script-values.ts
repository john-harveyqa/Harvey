// GitLab #4088: the credential values of an install script, found by reading the script as the shell does.
//
// One rule decides what the row hides beyond main's: a value is hidden whole only where the command that receives it is one of the
// commands listed below, called by its own name behind nothing but listed prefixes, with options that are listed too. Those take their
// arguments as data. Anywhere else (another command, a function or an alias of the script, a variable in a command's place, an option that
// is not listed, a text that echo or a here-document hands on) what receives the word may run it, so there only what the shared redactor
// hides in the whole script is hidden, and the rest prints as main's row prints it. Nothing in this file tries to follow a value further: a
// script that can give a listed name another meaning (UNSETTLED) has no command whose arguments are known to be data.
//
// A text that a shell is handed as written (`sh -c`, `eval`, `ssh`, `su -c`) is read again as a script. A command substitution inside a
// value is left out of it: the row is read to see what runs. Positions are those of the script as written.
//
// Bounds: NESTING_MAX openings and commands that start one another inside each other, TEXT_DEPTH_MAX texts inside each other, and
// WORK_PER_CHARACTER characters read for each one of the script. A script past one of them, or one that a shell refuses (a quote mark or an
// opening with no close), is not read as certain anywhere.
const NESTING_MAX = 24;
const TEXT_DEPTH_MAX = 4;
const WORK_PER_CHARACTER = 16;

const LITERAL = 0;
const EXPANSION = 1; // `$NAME`, `${NAME}`: the text names a value and is none
const SUBSTITUTION = 2; // one character that stands for `$(...)` or backquotes, or each of a `${...}` that is more than a name
const HOLE = "\uFFFC";

// A text with the place in the script of each of its characters: a character written `\x` starts at its backslash.
// `kinds`: what the shell that made the text of it put there. A text that a second shell reads keeps them.
interface Text { chars: string; from: number[]; to: number[]; kinds: number[] }
interface Word extends Text { bare: boolean[] } // `bare`: outside quote marks and not escaped
interface Body { text: Text; command: Word[] } // a here-document and the words of the command it is given to
type Span = [number, number];

class Unread extends Error {}
const isBlank = (c: string | undefined): boolean => c === " " || c === "\t";
const isMeta = (c: string | undefined): boolean => c === undefined || " \t\n;&|()<>".includes(c);
const RESERVED = new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "coproc", "in", "esac"]);

// Reads one text into its simple commands, in order.
class ShellReader {
  readonly commands: Word[][] = [];
  readonly bodies: Body[] = [];
  private i = 0;
  private nesting = 0;
  private expanding = 0; // inside a here-document the shell expands, or a `${...}`
  private readonly heredocs: { end: string; tabs: boolean; literal: boolean; command: Word[] }[] = [];
  constructor(private readonly text: Text, private readonly ansi: boolean) {}

  // Reads to the end. False when it was not read whole: past a bound, or where the shell finds no close.
  read(): boolean {
    try {
      this.list();
      const whole = this.i >= this.text.chars.length;
      while (this.i++ < this.text.chars.length) this.list(); // behind a `)` with no opening
      return whole;
    } catch (error) {
      if (error instanceof Unread) return false;
      throw error;
    }
  }

  private get c(): string | undefined {
    return this.text.chars[this.i];
  }
  private continuation(): boolean {
    return this.c === "\\" && this.text.chars[this.i + 1] === "\n";
  }

  // The commands up to the end, or up to the `)` that closes an opening (`inner`), which is left to the caller.
  private list(inner = false): void {
    if (++this.nesting > NESTING_MAX) throw new Unread();
    const { chars } = this.text;
    let command: Word[] = [];
    let cases = 0;
    const end = (): void => {
      if (command.length > 0) this.commands.push(command);
      command = [];
    };
    for (;;) {
      while (isBlank(this.c) || this.continuation()) this.i += this.c === "\\" ? 2 : 1;
      const c = this.c;
      if (c === undefined) {
        if (inner) throw new Unread();
        end();
        break;
      }
      if (c === "#") {
        while (this.c !== undefined && this.c !== "\n") this.i++;
        continue;
      }
      if (c === ")" && cases === 0) {
        end();
        break;
      }
      if (c === "\n" || c === ";" || c === "&" || c === "|" || c === ")") {
        end();
        this.i++;
        if (c === "\n") this.readHeredocs();
        continue;
      }
      if (c === "(") {
        const empty = command.length === 1 ? /^\([ \t]*\)/.exec(chars.slice(this.i, this.i + 16)) : null;
        command = [];
        if (empty !== null) this.i += empty[0].length; // the name of a function: UNSETTLED finds it
        else {
          this.i++;
          this.list(true);
          this.i++;
        }
        continue;
      }
      const redirect = /^\d*(?:<<<|<<-?|<>|>>|>\||[<>]&?)/.exec(chars.slice(this.i, this.i + 12))?.[0];
      if (redirect !== undefined && !(redirect.length === 1 && chars[this.i + 1] === "(")) {
        this.i += redirect.length;
        while (isBlank(this.c) || this.continuation()) this.i += this.c === "\\" ? 2 : 1;
        if (isMeta(this.c)) continue;
        const target = this.word();
        if (/<<-?$/.test(redirect)) this.heredocs.push({ end: target.chars, tabs: redirect.endsWith("-"), literal: target.bare.includes(false), command });
        continue;
      }
      const word = this.word();
      const plain = command.length === 0 && word.bare.every(Boolean) ? word.chars : "";
      if (plain === "case") cases++;
      if (plain === "esac") cases = Math.max(0, cases - 1);
      if (!RESERVED.has(plain)) command.push(word);
    }
    this.nesting--;
  }

  private readHeredocs(): void {
    const { chars } = this.text;
    for (const { end, tabs, literal, command } of this.heredocs.splice(0)) {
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
      if (literal) this.bodies.push({ text: slice(this.text, start, stop), command });
      else {
        // The shell runs a substitution in it, quote marks or not, and takes the backslash off what it would act on.
        const body = this.blank();
        this.expanding++;
        while (this.i < stop) {
          if (this.c === "\\" && /[$`\\\n]/.test(chars[this.i + 1] ?? "")) {
            if (chars[this.i + 1] !== "\n") this.add(body, this.i + 1, chars[this.i + 1]!, LITERAL, false, this.i);
            this.i += 2;
          } else if (this.c === "`" || (this.c === "$" && this.opening() !== undefined)) this.substitution(body);
          else this.add(body, this.i, chars[this.i++]!, LITERAL, false);
        }
        this.expanding--;
        this.bodies.push({ text: body, command });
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
      if (c === "\\") {
        if (chars[this.i + 1] !== "\n") this.add(word, Math.min(this.i + 1, chars.length - 1), chars[this.i + 1] ?? "\\", LITERAL, false, this.i);
        this.i += 2;
      } else if (c === "'") this.singleQuoted(word);
      else if (c === '"') this.doubleQuoted(word);
      else if (c === "$" || c === "`") this.expansion(word, true);
      else if ((c === "<" || c === ">") && chars[this.i + 1] === "(" && word.chars === "") this.substitution(word);
      else if (c === "(" && /^[A-Za-z_]\w*\+?=$/.test(word.chars)) {
        // An array: its items are words, not commands.
        const before = this.commands.length;
        this.i++;
        this.list(true);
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
    if (close < 0) throw new Unread();
    for (let k = open + 1; k < close; k++) this.add(word, k, this.text.chars[k]!, LITERAL, false);
    this.i = close + 1;
  }

  private doubleQuoted(word: Word): void {
    const { chars } = this.text;
    this.i++;
    for (;;) {
      const c = this.c;
      if (c === undefined) throw new Unread();
      if (c === '"') break;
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
    if (chars[k] !== "'") throw new Unread();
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
    if (outside && next === "'" && this.ansi) return this.dollarQuoted(word);
    if (outside && next === "'") return this.add(word, this.i, "$", LITERAL, true, this.i++);
    if (outside && next === '"') {
      this.i++;
      return;
    }
    const start = this.i;
    if (next === "{") {
      this.i += 2;
      this.expanding++;
      for (let quoted = false; this.c !== "}" || quoted; this.i++) {
        if (this.c === undefined) throw new Unread();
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
      this.expanding--;
      // Where a single quote mark stands in it, the brace that ends it depends on how the shell reads the mark.
      if (chars.slice(start, this.i).includes("'")) throw new Unread();
    } else if (next === "[") {
      const close = chars.indexOf("]", start);
      if (close < 0) throw new Unread();
      this.i = close + 1;
    } else this.i += /^\$(?:[A-Za-z_]\w*|[\d@*#?$!-])/.exec(chars.slice(start, start + 129))?.[0].length ?? 1;
    const kind = this.i - start === 1 ? LITERAL : /^\$(?:\{\w+\}|\w+|[@*#?$!-])$/.test(chars.slice(start, this.i)) ? EXPANSION : SUBSTITUTION;
    for (let k = start; k < this.i; k++) this.add(word, k, chars[k]!, kind, outside);
  }

  // `$(...)`, `<(...)` or backquotes: its commands are read, and one character stands for it in the word.
  private substitution(word: Word, quoted = false): void {
    const { chars, from, to, kinds } = this.text;
    const start = this.i;
    if (this.c === "`") {
      const body: Text = { chars: "", from: [], to: [], kinds: [] };
      let k = start + 1;
      for (; chars[k] !== "`"; k++) {
        // In a here-document or a `${...}` one shell takes the backslash off `\"` here and another does not.
        if (this.expanding > 0 && chars[k] === "\\" && chars[k + 1] === '"') throw new Unread();
        if (k >= chars.length) throw new Unread();
        const first = k;
        if (chars[k] === "\\" && (quoted ? /[`\\$"]/ : /[`\\$]/).test(chars[k + 1] ?? "")) k++;
        body.chars += chars[k]!;
        body.from.push(from[first]!);
        body.to.push(to[k]!);
        body.kinds.push(kinds[k]!);
      }
      const reader = new ShellReader(body, this.ansi);
      reader.nesting = this.nesting + 1;
      if (!reader.read()) throw new Unread();
      for (const command of reader.commands) this.commands.push(command);
      for (const inner of reader.bodies) this.bodies.push(inner);
      this.i = k + 1;
    } else {
      const bracket = this.c === "$" ? this.opening()! : this.i + 1;
      const sum = chars[bracket + 1] === "(" ? arithmeticEnd(chars, bracket) : undefined;
      if (sum !== undefined) this.i = sum;
      else {
        this.i = bracket + 1;
        this.list(true);
        this.i++;
      }
    }
    this.add(word, this.i - 1, HOLE, SUBSTITUTION, !quoted, start);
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

const words = (list: string): Set<string> => new Set(list.split(" ").filter(Boolean));

// What a script can hold that may give a listed name another meaning, or bring back an argument of an earlier command: a file or a text
// that is not in the script and is read as commands, an alias, a builtin called past its name, the search path named to be set, the shell's own record of what it ran or its trace of it.
const UNSETTLED: readonly RegExp[] = [
  /(?<![\w.-])source\s+\S/, /(?<![\w-])(?:alias|hash|enable|fc|builtin)(?![\w-])/, /(?<![\w-])eval(?![\w-])[^;\n]*[$`]/, /(?<![\w$]|\$\{)PATH(?!\w)/, /\$\{?_(?!\w)|\$\{!|BASH_|\bXTRACEFD\b/,
  /(?<![\w-])set\s+(?:-\w+\s+)*-\w*[xv]|xtrace|-o\s+verbose/, /["'$}]\s*\(\s*\)/,
];
// Names the script itself defines as functions.
const FUNCTIONS = /(?<![\w./+:@-])([\w./+:@-]+)\s*\(\s*\)|(?<![\w-])function\s+([^\s(){}]+)/g;

// Builtins that set the variables their arguments name.
const SETTERS = words("export declare typeset local readonly read mapfile readarray getopts printf");
const SHELLS = words("sh bash dash ash zsh ksh");
// Commands that start one other command, given as words. `switches` and `valued`: their options, every one of them: one that is not here
// (one that prints the command, too) leaves the command unread. `operands`: the words before that command. `dashes`: it stands behind the first `--`.
interface Prefix { switches?: string; valued?: string; operands?: number; dashes?: string }
const PREFIXES = new Map(Object.entries<Prefix>({
  sudo: { switches: "-A -B -E -H -K -k -N -n -P -S --preserve-env --set-home --non-interactive --stdin", valued: "-u -g -h -p -C -T -R -D -r -t -U --user --group --host --prompt --chdir --chroot --role --type" },
  doas: { switches: "-n", valued: "-u" }, env: { switches: "-i -0 - --ignore-environment", valued: "-u -C --unset --chdir" }, exec: { switches: "-c -l", valued: "-a" }, command: { switches: "-p" }, nohup: {},
  time: { switches: "-p" }, timeout: { switches: "-v --preserve-status --foreground --verbose", valued: "-k -s --kill-after --signal", operands: 1 }, gtimeout: { switches: "-v --preserve-status --foreground --verbose", valued: "-k -s --kill-after --signal", operands: 1 },
  nice: { valued: "-n --adjustment" }, ionice: { switches: "-t", valued: "-c -n --class --classdata" }, stdbuf: { valued: "-i -o -e --input --output --error" }, setsid: { switches: "-c -f -w" },
  xargs: { switches: "-0 -r -x", valued: "-n -P -I -L -s -d -E -a --max-args --max-procs --max-lines --delimiter --arg-file" }, "cross-env": {}, gosu: { operands: 1 }, "su-exec": { operands: 1 }, chroot: { operands: 1 },
  tini: { switches: "-s -v -g -w", valued: "-p -e" }, "dumb-init": { switches: "-c -v", valued: "-r --rewrite" },
  "wait-for-it": { dashes: "" }, "wait-for-it.sh": { dashes: "" }, dotenvx: { dashes: "run" }, runuser: { valued: "-u --user" },
}).map(([name, { switches = "", valued = "", ...rest }]) => [name, { switches: words(switches), valued: words(valued), ...rest }] as const));
const NPX_PROGRAMS = words("cross-env expo eas npm-cli-login");

// Clients whose `-p` is a password. MySQL's own takes it attached; a plain word after a blank there is a database name.
const MYSQL = /^(?:mysql(?:dump|admin|import|show|check|slap|pump)?|mariadb(?:-dump|-admin|-import)?)$/;
const PASSWORD_CLIENTS = words("mongo mongosh mongodump mongorestore mongoexport mongoimport mongostat mongotop mongofiles twine npm-cli-login oras");
const LOGIN_CLIENTS = words("docker podman nerdctl buildah skopeo oc cf az expo expo-cli eas crane gcrane krane helm");
// Clients that take a database's address, and their images, which start them.
const DATABASE_CLIENTS = words("psql pg_dump pg_restore pg_isready createdb dropdb redis-cli");
const CLIENT_IMAGE = /^(?:library\/)?(?:mysql|mariadb|percona|mongo|postgres|redis)(?::[\w.-]+)?$/;
const CONTAINERS = words("docker podman nerdctl kubectl oc docker-compose podman-compose");
const CONTAINER_OPTIONS = {
  switches: words("-d -i -t -T -P -q --rm --init --privileged --read-only --detach --interactive --tty --stdin --quiet --no-TTY --no-deps"),
  valued: words("-e -u -w -v -p -n -c -f -H -l --env --user --workdir --volume --publish --name --network --namespace --container --context --config --host --file --env-file --platform --hostname --label --mount --link --add-host --project-name --kubeconfig"),
};
const GIT_OPTIONS = { switches: words("-P --no-pager --bare"), valued: words("-C -c --git-dir --work-tree") };
const SSH_OPTIONS = { switches: words("-4 -6 -A -a -C -f -g -K -k -M -N -n -q -s -T -t -v -X -x -Y -y"), valued: words("-p -i -l -o -F -J -L -R -D -b -c -E -e -I -m -O -Q -S -W -w -B") };
// Not `-i` or `-l`: such a shell reads a start file first, which can give a listed name another meaning.
const SHELL_OPTIONS = { switches: words("-a -b -e -f -h -m -n -p -u -B -E -H -T"), valued: words("-o") };
const SSHPASS_OPTIONS = { switches: words("-e -v"), valued: words("-P -f -d") };
interface Options { switches: ReadonlySet<string>; valued: ReadonlySet<string> }

const PASSWORD_NAME = /(?:password|passwd|passphrase|secret|token|(?:api|access|secret|private|auth)[-_]?key|(?:^|[-_.\]])(?:pass|pwd))$/i;
const PASSWORD_SWITCH = /^(?:no|skip|without|with|ask|prompt|require|use)[-_]/i; // `--no-password db`
const isPasswordName = (name: string): boolean => (PASSWORD_NAME.test(name) || /[a-z\d](?:Pass|Pwd)$/.test(name)) && !PASSWORD_SWITCH.test(name) && !/^oldpwd$/i.test(name);
// The variable each client reads its password from.
const isPasswordVariable = (name: string, program: string): boolean => (name === "MYSQL_PWD" && MYSQL.test(program)) || (name === "PGPASSWORD" && DATABASE_CLIENTS.has(program)) || (name === "REDISCLI_AUTH" && program === "redis-cli");
const ADDRESS = /^["'\\$]*(?:[^\s:=/@"'\\]{1,128}@)?[a-z][a-z0-9+.-]{0,30}:\/\//i;
const PLAIN_VALUE = /^(?:true|false|yes|no|on|off|null|none|\d+|%[sqd])$/i;
const PUBLIC_HEADER = /^(?:accept(?:-\w+)?|cache-control|connection|content-\w+|host|origin|pragma|range|referer|user-agent|x-github-api-version|x-request-id|x-requested-with)$/i;
const OPERATORS = /[\s;|&()<>`]/;
// A password by its look: small letters, capitals and digits, and no relative path or file name.
const looksSecret = (value: string): boolean => /\d/.test(value) && /[a-z]/.test(value) && /[A-Z]/.test(value) && !/^(?:\.{1,2}\/|~)|\.\w{1,4}$/.test(value);

const isLiteral = (text: Text): boolean => text.kinds.every((kind) => kind === LITERAL);
// The program a word names: a bare name, or one in a folder of the system's.
const programOf = (word: Word | undefined): string => (word === undefined || !isLiteral(word) ? "" : /^(?:\/(?:usr|bin|sbin|opt)\/(?:[\w.-]+\/)*)?([\w.+-]+?)(?:\.exe)?$/.exec(word.chars)?.[1] ?? "");

class ValueFinder {
  readonly found: { from: number; to: number; sure: boolean }[] = [];
  settled: boolean;
  private behind = 0; // how many commands the one that is read stands behind (`sudo env mysql`)
  private readonly functions: ReadonlySet<string>;
  private readonly named = new Map<string, number>(); // how often the script holds each name

  constructor(script: string, private budget: number, private readonly ansi: boolean) {
    for (const [name] of script.matchAll(/(?<!\w)[A-Za-z_]\w*/g)) this.named.set(name, (this.named.get(name) ?? 0) + 1);
    // As written, and as the shell joins a word that is written in parts (`al""ias`).
    const joined = script.replace(/\\[\r\n]+|["'\\]/g, "");
    this.settled = !UNSETTLED.some((shape) => shape.test(script) || shape.test(joined));
    this.functions = new Set([...script.matchAll(FUNCTIONS), ...joined.matchAll(FUNCTIONS)].map((name) => (name[1] ?? name[2]!).replace(/["'\\]/g, "")));
  }

  // `sure`: a shell reads this text as it stands here.
  text(text: Text, depth: number, sure: boolean): void {
    this.budget -= text.chars.length;
    if (depth > TEXT_DEPTH_MAX || this.budget < 0) {
      this.settled = false;
      return;
    }
    const reader = new ShellReader(text, this.ansi);
    if (!reader.read() && sure) this.settled = false;
    for (const command of reader.commands) this.command(command, 0, depth, sure);
    for (const { text: body, command } of reader.bodies) this.text(body, depth + 1, sure && command.length === 1 && this.is(command[0]!, SHELLS) && isLiteral(body));
  }

  // Whether `word` is one of `names` and has not been given another meaning.
  private is(word: Word | undefined, names: ReadonlySet<string>): boolean {
    const program = programOf(word);
    return names.has(program) && !this.functions.has(program);
  }

  // `word` from `start` to `end`: all but its substitutions, when anything in it is a literal.
  private hide(word: Word, start: number, sure: boolean, end = word.chars.length): void {
    if (PLAIN_VALUE.test(word.chars.slice(start, end)) || word.chars.startsWith("[REDACTED", start)) return;
    for (let a = start; a < end;) {
      let b = a;
      let literal = false;
      for (; b < end && word.kinds[b] !== SUBSTITUTION; b++) literal ||= word.kinds[b] === LITERAL && /[^\s\\"'/:]/.test(word.chars[b]!);
      if (literal) this.found.push({ from: word.from[a]!, to: word.to[b - 1]!, sure });
      a = b + 1;
    }
  }

  // The login of an address that `word` holds from `start` on, and the values of its query that a password's name stands before.
  private address(word: Word, start: number, sure: boolean, git = false): void {
    const text = word.chars.slice(start);
    const lead = ADDRESS.exec(text)?.[0].length;
    if (lead === undefined) return;
    const authority = lead + (/[/?#]/.exec(text.slice(lead))?.index ?? text.length - lead);
    // An `@` behind the host is one of the path, except where such an address has none: a repository's, a database's.
    const inAuthority = text.lastIndexOf("@", authority - 1);
    const whole = git || !/^(?:[^/]*@)?(?:https?|wss?|git\+)/i.test(text);
    const last = text.lastIndexOf("@");
    const at = inAuthority > lead && !(whole && !/[?#]/.test(text.slice(inAuthority, last))) ? inAuthority : last;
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
      if (hidden) this.hide(word, start + lead, sure, start + at);
    }
    // An operator or a line break outside quote marks ended the word inside the login; what follows is a command and prints.
    if (last < 0 && git && /^[a-z][a-z0-9+.-]*:\/\/[^\s:/?#@]+:(?!\W{0,3}port\b|\d{1,5}(?:[/?#]|$)|\$)[^@]+$/i.test(text) && !text.startsWith("localhost:", lead)) this.hide(word, start + lead, sure);
    const query = text.indexOf("?", hidden ? at : lead);
    if (query < 0) return;
    for (const pair of text.slice(query).matchAll(/[?&]([\w.[\]-]{1,128})=([^&]*)/g)) {
      const from = query + pair.index + pair[0].length - pair[2]!.length;
      if (isPasswordName(pair[1]!)) this.hide(word, start + from, sure, start + from + pair[2]!.length);
    }
  }

  // `NAME=value`. False when `word` is none. `program`: the listed client it is given to, if any. Another program can read a variable and
  // run it, so there an address is hidden only when it is one plain word, and a client's password when it looks like one, and neither when the
  // script names the variable again.
  private assignment(word: Word, program: string, sure: boolean): boolean {
    const name = /^([A-Za-z_]\w{0,127})\+?=/.exec(word.chars)?.[1];
    if (name === undefined || !word.kinds.slice(0, name.length + 1).every((kind) => kind === LITERAL)) return false;
    const start = word.chars.indexOf("=") + 1;
    const value = word.chars.slice(start);
    const once = this.named.get(name) === 1;
    const plain = sure && once && !OPERATORS.test(value) && isLiteral(word);
    if (isPasswordName(name) || name === "REDISCLI_AUTH") this.hide(word, start, (sure && once && isPasswordVariable(name, program)) || (plain && /^(?:MYSQL_PWD|PGPASSWORD|REDISCLI_AUTH)$/.test(name) && looksSecret(value)));
    this.address(word, start, plain);
    return true;
  }

  // The index behind the options that stand at `at`. Undefined at one that is not listed, or that a variable can split in two.
  private behindOptions(list: readonly Word[], at: number, { switches, valued }: Options): number | undefined {
    let i = at;
    while (i < list.length && /^-/.test(list[i]!.chars)) {
      const word = list[i++]!;
      const option = word.chars;
      if (word.kinds.some((kind, k) => kind !== LITERAL && word.bare[k])) return undefined;
      if (option === "--") return i;
      if (option.startsWith("--")) {
        const name = option.replace(/=.*$/s, "");
        if (!valued.has(name) && !switches.has(name)) return undefined;
        if (valued.has(option)) i++;
      } else if (!switches.has(option) && !/^-\d+$/.test(option)) {
        let k = 1;
        while (k < option.length && switches.has(`-${option[k]!}`)) k++;
        if (k < option.length && !valued.has(`-${option[k]!}`)) return undefined;
        if (k === option.length - 1) i++;
      }
      const value = list[i - 1];
      if (value !== undefined && value !== word && value.kinds.some((kind, k) => kind !== LITERAL && value.bare[k])) return undefined;
    }
    return i;
  }

  // One simple command, from its word `at` on.
  private command(list: readonly Word[], at: number, depth: number, sure: boolean): void {
    if (this.behind >= NESTING_MAX) {
      this.settled = false;
      return;
    }
    this.behind++;
    let i = at;
    while (i < list.length && /^[A-Za-z_]\w*\+?=/.test(list[i]!.chars)) i++;
    if (i < list.length && !isLiteral(list[i]!) && sure) this.settled = false; // what a variable or an output names can be `eval` or `alias`
    if (sure && list.slice(i, i + 2).some(({ chars }) => chars === ".") && (list[i]!.chars === "." || /^(?:command|builtin)$/.test(list[i]!.chars))) this.settled = false; // reads a file as commands
    if (sure && this.namesAtRun(list, i)) this.settled = false; // the name can be PATH
    const client = sure ? this.read(list, i, depth) : undefined;
    for (let k = at; k < i; k++) this.assignment(list[k]!, client ?? "", sure);
    if (client === undefined && i < list.length) this.unsure(list, i, depth);
    this.behind--;
  }

  // Whether the command at `at` sets a variable whose name is not written in the script (`read $V`).
  private namesAtRun(list: readonly Word[], at: number): boolean {
    const program = programOf(list[at]);
    if (!SETTERS.has(program)) return false;
    const given = list.slice(at + 1);
    // `printf` sets one only behind `-v`, which a first argument that is not written here can be.
    if (program === "printf") return given.slice(0, given[0]?.chars === "-v" ? 2 : 1).some((word) => !isLiteral(word));
    if (/^(?:read|mapfile|readarray|getopts)$/.test(program)) return !given.every(isLiteral);
    return !given.every(({ chars, kinds }) => kinds.slice(0, /=|$/.exec(chars)!.index).every((kind) => kind === LITERAL));
  }

  // Reads a command that is listed, and returns the client that its variables are given to (or ""). Undefined when it is not, or when
  // anything in front of the arguments is not.
  private read(list: readonly Word[], i: number, depth: number): string | undefined {
    const program = programOf(list[i]);
    if (i >= list.length) return "";
    if (program === "" || this.functions.has(program)) return undefined;
    const args = i + 1;
    const text = (value: Text): string | undefined => {
      if (!isLiteral(value)) return undefined; // the shell that reads it finds other quote marks than those written here
      this.text(value, depth + 1, true);
      return "";
    };
    const behind = (at: number | undefined): string | undefined => {
      if (at === undefined || at >= list.length) return undefined;
      this.command(list, at, depth, true);
      let k = at;
      while (k < list.length && /^[A-Za-z_]\w*\+?=/.test(list[k]!.chars)) k++;
      return programOf(list[k]);
    };
    const prefix = PREFIXES.get(program);
    if (prefix !== undefined) {
      if (prefix.dashes !== undefined) {
        const dash = list.findIndex((word, k) => k >= args && word.chars === "--");
        return dash < 0 || (prefix.dashes !== "" && list[args]?.chars !== prefix.dashes) ? undefined : behind(dash + 1);
      }
      const at = this.behindOptions(list, args, prefix);
      if (at === undefined || (program === "runuser" && at === args)) return undefined;
      return list.slice(at, at + (prefix.operands ?? 0)).every(isLiteral) ? behind(at + (prefix.operands ?? 0)) : undefined;
    }
    if (program === "export") {
      for (const word of list.slice(args)) this.assignment(word, "", true);
      return "";
    }
    if (program === "npx") {
      const at = this.behindOptions(list, args, { switches: words("-y --yes -q --quiet --no-install"), valued: words("") });
      return at !== undefined && NPX_PROGRAMS.has(programOf(list[at])) ? behind(at) : undefined;
    }
    if (program === "find") {
      const exec = list.findIndex((word, k) => k >= args && /^-exec(?:dir)?$/.test(word.chars));
      const end = list.findIndex((word, k) => k > exec && /^[;+]$/.test(word.chars));
      if (exec < 0 || end !== list.length - 1) return undefined;
      this.command(list.slice(0, end), exec + 1, depth, true);
      return "";
    }
    if (SHELLS.has(program)) return this.shellText(list, args, text);
    if (program === "eval") return text(joined(list.slice(args)));
    if (program === "ssh") {
      const at = this.behindOptions(list, args, SSH_OPTIONS);
      return at === undefined || at + 1 >= list.length ? undefined : text(joined(list.slice(at + 1)));
    }
    if (program === "su") {
      const at = list.findIndex((word, k) => k >= args && /^(?:-c|--command)$/.test(word.chars));
      return at < 0 || at + 2 !== list.length || !list.slice(args, at).every(({ chars }) => /^(?:-|-l|--login|[\w.-]+)$/.test(chars) && !/^-[^l]/.test(chars)) ? undefined : text(list[at + 1]!);
    }
    if (program === "sshpass") {
      let at = this.behindOptions(list, args, SSHPASS_OPTIONS) ?? args;
      const attached = /^-p./s.test(list[at]?.chars ?? "");
      if (!list[at]?.chars.startsWith("-p")) return undefined;
      if (attached) this.hide(list[at]!, 2, true);
      else if (list[++at] !== undefined) this.hide(list[at]!, 0, true);
      return behind(at + 1);
    }
    if (CONTAINERS.has(program)) {
      const inside = this.inContainer(list, program, args);
      if (inside !== undefined) {
        for (const word of inside.environment) this.assignment(word, "", true);
        return behind(inside.at);
      }
    }
    if (this.login(list, i, program)) return this.client(list, args, program);
    if (MYSQL.test(program) || PASSWORD_CLIENTS.has(program)) return this.client(list, args, program);
    if (DATABASE_CLIENTS.has(program) || program === "curl" || program === "wget") {
      for (let k = args; k < list.length; k++) if (program === "curl" || program === "wget") k += this.request(list[k]!, list[k + 1], program, true);
      else this.address(list[k]!, /^--[\w-]+=/.exec(list[k]!.chars)?.[0].length ?? 0, true);
      return program;
    }
    return this.repository(list, args, program) ? "" : undefined;
  }

  // `sh -c text`: undefined unless the text is the last word. Words behind it are the text's `$0`, `$1` and so on.
  private shellText(list: readonly Word[], args: number, text: (value: Text) => string | undefined): string | undefined {
    for (let k = args; k + 1 < list.length; k++) {
      const option = list[k]!.chars;
      if (!isLiteral(list[k]!)) return undefined;
      if (/^-[a-z]*c$/.test(option) && [...option.slice(1, -1)].every((letter) => SHELL_OPTIONS.switches.has(`-${letter}`))) return k + 2 === list.length ? text(list[k + 1]!) : undefined;
      if (SHELL_OPTIONS.valued.has(option)) k++;
      else if (!SHELL_OPTIONS.switches.has(option)) return undefined;
    }
    return undefined;
  }

  // The command that `docker exec`, `docker run` of a client's own image or `kubectl exec ... --` starts. `at` is undefined when it is not known.
  private inContainer(list: readonly Word[], program: string, args: number): { at: number | undefined; environment: Word[] } | undefined {
    let i = this.behindOptions(list, args, CONTAINER_OPTIONS);
    const compose = program.endsWith("-compose") || (i !== undefined && list[i]?.chars === "compose");
    if (i !== undefined && list[i]?.chars === "compose") i = this.behindOptions(list, i + 1, CONTAINER_OPTIONS);
    if (i !== undefined && list[i]?.chars === "container") i++;
    const verb = i === undefined ? "" : list[i]?.chars;
    if (verb !== "exec" && verb !== "run") return undefined;
    const first = i! + 1;
    const kube = program === "kubectl" || program === "oc";
    const name = this.behindOptions(list, first, CONTAINER_OPTIONS);
    const environment: Word[] = [];
    for (let k = first; k < (name ?? first) - 1; k++) if (/^(?:-e|--env)$/.test(list[k]!.chars)) environment.push(list[k + 1]!);
    if (name === undefined || name >= list.length || (verb === "run" && (kube || compose || !CLIENT_IMAGE.test(list[name]!.chars))) || list[name]!.kinds.some((kind, k) => kind !== LITERAL && list[name]!.bare[k])) return { at: undefined, environment };
    if (!kube) return { at: name + 1, environment };
    const dash = this.behindOptions(list, name + 1, CONTAINER_OPTIONS);
    return { at: dash !== undefined && list[dash - 1]!.chars === "--" ? dash : undefined, environment };
  }

  // Whether the command at `at` is a client's login: `docker login`, `helm registry login`.
  private login(list: readonly Word[], at: number, program: string): boolean {
    if (!LOGIN_CLIENTS.has(program)) return false;
    const i = this.behindOptions(list, at + 1, CONTAINER_OPTIONS);
    if (i === undefined) return false;
    return list[/^(?:registry|auth)$/.test(list[i]?.chars ?? "") ? i + 1 : i]?.chars === "login";
  }

  // The arguments of a client whose `-p` is a password.
  private client(list: readonly Word[], args: number, program: string): string {
    const mysql = MYSQL.test(program);
    for (let k = args; k < list.length; k++) {
      const { chars } = list[k]!;
      const next = list[k + 1];
      if (chars === "-p" || chars === "--password" || chars === "--pwd") {
        if (next === undefined || next.chars.startsWith("-")) continue;
        if (!mysql || !/^[\w.-]+$/.test(next.chars) || looksSecret(next.chars)) this.hide(next, 0, true);
        k++;
      } else if (/^-p/.test(chars)) this.hide(list[k]!, chars[2] === "=" && !mysql ? 3 : 2, true);
      else if (/^--(?:password|pwd)=/.test(chars)) this.hide(list[k]!, chars.indexOf("=") + 1, true);
      else this.address(list[k]!, chars.startsWith("--") ? chars.indexOf("=") + 1 : 0, true);
    }
    return program;
  }

  // A word of a curl or wget command, or of one that is not known: a user, a header or an address. How many words behind it were read with it.
  private request(word: Word, next: Word | undefined, program: string, sure: boolean): number {
    const option = (program === "wget" ? /^(--header|--password|--http-password|--ftp-password|--proxy-password)(?:=|$)/ : /^(-u|-U|-H|-x|--user|--proxy-user|--header|--proxy)(?:=|$|(?<=^-\w))/).exec(word.chars);
    if (option === null) {
      this.address(word, 0, sure);
      return 0;
    }
    const apart = word.chars === option[1];
    const value = apart ? next : word;
    const start = apart ? 0 : option[0].length;
    if (value === undefined) return 0;
    if (/password$/.test(option[1]!)) this.hide(value, start, sure);
    else if (/^(?:-H|--header)$/.test(option[1]!)) this.header(value, start, sure);
    else if (/^(?:-x|--proxy)$/.test(option[1]!)) this.address(value, start, sure);
    else if (value.chars.includes(":", start)) this.hide(value, value.chars.indexOf(":", start) + 1, sure);
    return apart ? 1 : 0;
  }

  private header(word: Word, start: number, sure: boolean): void {
    const header = /^["'\\]*([\w-]{1,128}):(?!\/\/)\s*(?:(?:bearer|basic|token|digest|negotiate)\s+)?/i.exec(word.chars.slice(start));
    if (header !== null && !PUBLIC_HEADER.test(header[1]!)) this.hide(word, start + header[0].length, sure);
  }

  // The addresses that git's own transfer commands and a package manager's install take. False for any other call.
  private repository(list: readonly Word[], args: number, program: string): boolean {
    const git = program === "git";
    if (!git && !/^(?:npm|yarn|pnpm)$/.test(program)) return false;
    const verb = git ? this.behindOptions(list, args, GIT_OPTIONS) : args;
    if (verb === undefined || list[verb] === undefined || !isLiteral(list[verb]!)) return false;
    const call = `${list[verb]!.chars} ${list.slice(verb + 1).find(({ chars }) => !chars.startsWith("-"))?.chars ?? ""}`;
    if (!(git ? /^(?:clone|fetch|pull|push|ls-remote) |^remote (?:add|set-url)$|^submodule add$/ : /^(?:install|i|add) /).test(call)) return false;
    // The value of these is a command or a setting that can name one.
    // For `push` and `pull`, `-u` and `-c` take no such value.
    const named = /^(?:push|pull) /.test(call) ? /^(?:--config|--upload-pack|--exec|--receive-pack|--template)$/ : /^(?:-c|--config|-u|--upload-pack|--exec|--receive-pack|--template)$/;
    for (let k = verb + 1; k < list.length; k++) if (!git || !named.test(list[k - 1]!.chars)) this.address(list[k]!, 0, true, true);
    return true;
  }

  // The words of a command that may run them: what could be a value there, for the shared redactor to judge. A text among them that a shell may be
  // handed is read the same way.
  private unsure(list: readonly Word[], at: number, depth: number): void {
    const text = joined(list.slice(at + 1));
    if (programOf(list[at]) === "eval" && !isLiteral(text)) this.settled = false;
    if (list.length > at + 1 && /^(?:echo|printf|eval|ssh|su|sh|bash|dash|zsh|watch|trap)$/.test(programOf(list[at]))) this.text(text, depth + 1, false);
    let client = false;
    for (let k = at; k < list.length; k++) {
      const name = programOf(list[k]);
      client ||= MYSQL.test(name) || PASSWORD_CLIENTS.has(name) || LOGIN_CLIENTS.has(name) || name === "sshpass";
      const word = unmarked(list[k]!);
      const { chars } = word;
      const next = list[k + 1];
      if (this.assignment(word, "", false)) continue;
      const key = /^(-{0,2}[A-Za-z][\w.[\]-]{0,127})([=:]?)/.exec(chars);
      if (key !== null && isPasswordName(key[1]!.replace(/^-+/, ""))) {
        if (chars.length > key[0].length && key[2] !== "") this.hide(word, key[0].length, false);
        else if (chars.length === key[0].length && next !== undefined) this.hide(next, 0, false);
      } else if (client && chars === "-p" && next !== undefined) this.hide(next, 0, false);
      else if (client && /^-p./.test(chars)) this.hide(word, 2, false);
      else if (key?.[2] === "=") this.address(word, key[0].length, false);
      else this.request(word, next, "", false);
    }
  }
}

function joined(list: readonly Word[]): Text {
  const out: Text = { chars: "", from: [], to: [], kinds: [] };
  for (const word of list) {
    if (out.chars !== "") {
      out.chars += " ";
      out.from.push(word.from[0] ?? 0);
      out.to.push(word.from[0] ?? 0);
      out.kinds.push(LITERAL);
    }
    out.chars += word.chars;
    for (let k = 0; k < word.chars.length; k++) {
      out.from.push(word.from[k]!);
      out.to.push(word.to[k]!);
      out.kinds.push(word.kinds[k]!);
    }
  }
  return out;
}

const slice = ({ chars, from, to, kinds }: Text, start: number, end?: number): Text => ({ chars: chars.slice(start, end), from: from.slice(start, end), to: to.slice(start, end), kinds: kinds.slice(start, end) });

// `word` without the quote marks in front of it that the shell takes as characters (`\"--password=ab\"`).
function unmarked(word: Word): Word {
  let marks = 0;
  while (/^["'\\$]$/.test(word.chars[marks] ?? "") && word.kinds[marks] === LITERAL) marks++;
  return marks === 0 ? word : { ...slice(word, marks), bare: word.bare.slice(marks) };
}

/** The places in `script` that hold a credential. `shared`: the places the shared redactor hides in the whole script, in order. */
export function installScriptValues(script: string, shared: readonly Span[]): Span[] {
  const from = Array.from({ length: script.length }, (_, i) => i);
  const text: Text = { chars: script, from, to: from.map((i) => i + 1), kinds: from.map(() => LITERAL) };
  const redacted = marked(script.length, shared);
  const read = (ansi: boolean): Uint8Array => {
    const finder = new ValueFinder(script, WORK_PER_CHARACTER * (script.length + 256), ansi);
    finder.text(text, 0, true);
    const hidden = marked(script.length, finder.found.filter(({ sure }) => sure && finder.settled).map((place): Span => [place.from, place.to]));
    const judged = marked(script.length, finder.found.map((place): Span => [place.from, place.to]));
    for (let i = 0; i < script.length; i++) hidden[i]! |= judged[i]! & redacted[i]!;
    return hidden;
  };
  const hidden = read(true);
  // An escaped apostrophe in `$'...'` ends the text in a shell that does not know the form: only what both readings hide is hidden.
  if (/\$'(?:[^'\\]|\\[^])*\\'/.test(script)) for (const [i, other] of read(false).entries()) hidden[i]! &= other;
  const out: Span[] = [];
  for (let i = 0; i < script.length; i++) {
    if (hidden[i] === 0) continue;
    const start = i;
    while (hidden[i] === 1) i++;
    out.push([start, i]);
  }
  return out;
}

// One mark for each character of the script that a span covers.
function marked(length: number, spans: readonly Span[]): Uint8Array {
  const edges = new Int32Array(length + 1);
  for (const [a, b] of spans) {
    edges[a]! += 1;
    edges[b]! -= 1;
  }
  const out = new Uint8Array(length);
  for (let i = 0, open = 0; i < length; i++) out[i] = (open += edges[i]!) > 0 ? 1 : 0;
  return out;
}
