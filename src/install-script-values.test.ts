import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { recordMaskedNames, redactedPath } from "./scan/evidence-label.js";
import { installScriptValues } from "./scan/install-script-values.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";

// With the reader answering nothing, the row is the one main printed before GitLab #4088: `without` reads it so, and the digest below
// holds it to rows that main's own code made.
const reader = vi.hoisted(() => ({ off: false }));
vi.mock("./scan/install-script-values.js", async (original) => {
  const real = await original<typeof import("./scan/install-script-values.js")>();
  return { installScriptValues: (...given: Parameters<typeof real.installScriptValues>) => (reader.off ? [] : real.installScriptValues(...given)) };
});
function without<T>(read: () => T): T {
  reader.off = true;
  try {
    return read();
  } finally {
    reader.off = false;
  }
}

// GitLab #4088: a password in an install script is hidden where the command that takes it is known to take it as data. Everywhere else the
// row is main's, with no more hidden than the shared redactor hides. Every value here is made up and built from pieces, so this file holds
// no whole credential-shaped literal.
const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog9"].join("");
const H = "[REDACTED]";
const SLASH = `${A}/${Z}`;
const OPERATOR = `${A}/;${Z}`;

const row = (...scripts: string[]): Finding => checkInstallScripts(scripts.map((text, i) => ({ label: i === 0 ? "package.json" : `packages/p${i}/package.json`, scripts: { postinstall: text } })))[0]!;
const printed = (text: string): string => row(text).evidence.replace(/^.*?postinstall: /, "");
const meta: ReportMeta = {
  client: "Acme", subtitle: "Row review", date: "2026-12-31", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// The three places a row reaches a client, each made by the code that makes it for a client.
const delivered = (...scripts: string[]): { finding: string; html: string; sarif: string } => {
  const finding = row(...scripts);
  const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding], meta);
  return { finding: JSON.stringify(finding), html: buildHtml(document), sarif: JSON.stringify(toSarif([finding], { coverage: [{ module: "M3", status: "ran" }] } as never)) };
};
const hiddenEverywhere = (...scripts: string[]): void => {
  for (const script of scripts) {
    for (const [place, text] of Object.entries(delivered(script))) {
      expect.soft(text, `${place}: ${script}`).toContain("postinstall");
      for (const part of [A, Z]) expect.soft(text, `${place}: ${script}`).not.toContain(part);
    }
  }
};
const address = (password: string, scheme = "https", host = "h.invalid/r.git"): string => `${scheme}://bob:${password}@${host}`;

describe("a password with a slash after a short flag (row A)", () => {
  it.each([
    "sudo -u root mysql", "sudo -E mysql", "sudo --user=root mysql", "sudo -Hu root mysql", "env -i mysql", "env -u X A=b mysql", "time -p mysql", "timeout -k 5 10s mysql", "timeout --signal=KILL 10 mysql",
    "nice -n 10 mysql", "ls | xargs -n1 mysql", "npx cross-env A=b mysql", "cross-env A=b mysql", "if mysql", "until mysql", "while ! mysql", "A=$(date) mysql", 'A="$(date)" mysql',
    'mysql -u "$(whoami)"', "mysql -u $(whoami)", "mysql -h`hostname`", "mysql.exe", "gosu root mysql", "tini -s -- mysql", "dumb-init mysql", "wait-for-it db:1 -t 3 -- mysql", "dotenvx run -f a -- mysql", "runuser -u x -- mysql",
    "docker --config d login -u bob", "docker -H tcp://h login -u bob", "docker.exe login -u bob", "docker run --rm mysql mysql -h h", "docker run --rm -e A=b mysql:8 mysqldump -u root", "docker exec -i db mysql", "docker container exec db mysql",
    "docker compose exec -T db mysql", "kubectl exec -it pod -- mysql -u root", "helm registry login h.invalid -u bob", "mongo h/db -u bob", "mongodump -h h -u bob", "expo login -u bob", "npx npm-cli-login -u bob",
    "twine upload dist/* -u bob", "crane auth login h -u bob", "oras login -u bob h", "ssh h mysql", "sshpass",
  ])("is hidden after %j", (command) => {
    hiddenEverywhere(...['"', "'", ""].map((q) => `${command} -p ${q}${SLASH}${q} app`));
    expect(printed(`${command} -p "${SLASH}" app && ./x.sh`)).toMatch(/ -p "\[REDACTED\]" app && \.\/x\.sh$/);
  });
  it("prints a substitution in it, and hides what stands around one", () => {
    expect(printed(`mysql -p "${A}/$(./x.sh)${Z}" app`)).toBe(`mysql -p "${H}$(./x.sh)${H}" app`);
    expect(printed(`mysql -p "${A}/\`./x.sh\`${Z}" app`)).toBe(`mysql -p "${H}\`./x.sh\`${H}" app`);
    hiddenEverywhere(`mysql -p $'${SLASH}'`, `sh -c 'mysql -p \\"${SLASH}\\" app'`, `mysql "-p" "${SLASH}"`, `find . -exec mysql -p "${OPERATOR}" \\;`);
  });
});

describe("a repository's address whose password holds a slash (row B)", () => {
  const forms = (command: string): string[] => [`${command} "${address(SLASH)}"`, `${command} '${address(SLASH)}' d`, `${command} ${address(SLASH)}`];
  const inShell = (command: string): string => `sh -c "${command.replaceAll('"', '\\"')} '${address(SLASH)}'"`;
  it.each(["-c a=b", "--config a=b", "--template d", "-u p", "-4", "-j8", "-qb main", "--server-option x", "--server-option=x", "--reject-shallow", "--ref-format files", "--bundle-uri u", "$OPTS", '--branch "$(cat b)"', "--branch $(cat b)"])("is hidden after git clone %s", (option) => {
    hiddenEverywhere(...forms(`git clone ${option}`), ...(option.includes("$") ? [] : [inShell(`git clone ${option}`)]));
  });
  it.each([
    'git -C "a b" clone', "git -c 'http.x=y' clone", "sudo -E git clone", "timeout 60 git clone", "env -i git clone", "npx cross-env A=b git clone", "if ! git clone", "A=$(x) git clone", "git.exe clone",
    "git remote add origin", "git remote set-url --push origin", "git submodule add -b main", "git fetch --depth 1", "git pull --rebase", "git push -u", "git push --force", "git ls-remote --tags", "npm install", "npm i -g", "npm i -E", "yarn add -D", "yarn add -E", "pnpm add",
  ])("is hidden after %s", (command) => {
    hiddenEverywhere(...forms(command), ...(command.includes("$") ? [] : [inShell(command)]));
  });
  it("prints ports, references and packages as before", () => {
    for (const script of [
      'git clone "https://h.invalid:8443/a@b/r.git"', 'git clone "https://h.invalid:$PORT/a@b"', "npm i http://reg:4873/foo@1.2.3", 'curl "http://localhost:8080/@scope/pkg@h.co"', "curl https://h.co:8443/a@b.co",
      'curl "https://unpkg.com/react@18/x;y"', "docker run -p 8080:80 x", 'echo "see https://h.invalid/a: ask bob@b.co"', "printf 'username=ci\\npassword=%s\\n' \"$T\" | git credential approve", "node -p \"require('./package.json').version\"",
    ]) expect.soft(printed(script)).toBe(script);
  });
});

describe("a value over a line break, and one behind quote marks that do not pair (rows C and D)", () => {
  it.each([["a plain line break", "\n"], ["a backslash break and indentation", "\\\n  "]])("is hidden over %s", (_name, mark) => {
    const value = `${A}${mark}${Z}`;
    for (const command of ["sudo -E mysql", "timeout 5 mysql", "helm registry login -u b", "mongo"]) hiddenEverywhere(`${command} -p "${value}" x`, `${command} -p"${value}" x`, `${command} '-p${value}' x`);
    hiddenEverywhere(`eval "mysql -p '${value}'"`, `ssh h "mysql -p '${value}'"`, `su -c "mysql -p '${value}'"`, `su x -c "mongo --password '${value}'"`, `mysql -h echo -p "${value}"`, `mongo --pwd "${value}$(date)${Z}"`, `mongo --pwd $'${value}'`, `mongo "--pwd" "${value}"`, `tool --pwd "${value}"`);
  });
  it.each([
    ["a here-document with an inch mark", 'cat <<E\n5" disk\nE\n'], ["a here-document with an apostrophe", "cat <<'E'\nit' x\nE\n"], ["a comment with both", "# it's 5\"\n"], ["an escaped mark", 'echo 5\\" ; '], ["an assignment of a client's path", "mysql=/usr/bin/mysql; "],
  ])("is hidden behind %s", (_name, lead) => {
    hiddenEverywhere(`${lead}mysql -p "${SLASH}" x`, `${lead}mysql -p '${SLASH}' x`, `${lead}mysql -p "${A}\n${Z}" x`, `${lead}git clone '${address(SLASH)}'`);
  });
  it("is hidden with a backslash in it", () => {
    hiddenEverywhere(`mysql -p ab\\c/${Z}`, `mysql -p ${A}\\q/${Z}`, `mysql -p ${A}/x\\4${Z}`);
  });
});

describe("connection strings, arguments in quotes and every other key", () => {
  it.each(["\n", "\\\n", "/", " ", "/;", " /", ";"])("a connection string whose password holds %j (items 4 and 14)", (mark) => {
    const url = address(`${A}${mark}${Z}`, "postgres", "localhost/db");
    hiddenEverywhere(`psql "${url}" -c x`, `psql '${url}'`, `sh -c "psql '${url}'; next"`, `OUT=$(psql "${url}")`, `OUT="$(psql "${url}")"`, `pg_dump --dbname="${url}" x`, `mongosh "${address(`${A}${mark}${Z}`, "mongodb+srv", "h/db")}"`);
  });
  it("a connection string with a slash, bare or in a variable that is not named again", () => {
    const url = address(SLASH, "postgres", "h.invalid/db");
    hiddenEverywhere(`psql ${url}`, `DATABASE_URL="${url}" node a.js`, `export DATABASE_URL='${url}'`, `DATABASE_URL=${url} node a`);
  });
  // 545-S1-2: an option letter that takes no value, or one that is no command, in front of an address.
  it.each(["psql -X", "psql -x", "psql -e", "psql -E", "pg_dump -c", "pg_dump -C", "pg_restore -x", "redis-cli -x"])("a connection string right behind %j", (command) => {
    hiddenEverywhere(`${command} "${address(SLASH, "postgres")}"`, `${command} "${address(OPERATOR, "postgres")}"`);
  });
  it.each(["wget -c", "wget -x", "curl -x"])("an address right behind %j", (command) => {
    hiddenEverywhere(`${command} "${address(SLASH)}"`);
  });
  it.each([";", "]", "}", ",", ")"])("mysql's attached flag in quotes with %j in the value (item 15)", (mark) => {
    hiddenEverywhere(`mysql "-p${A}${mark}${Z}" db`, `mysql '-p${mark}${A}${Z}' db`, `sh -c "mysql '-p${A}${mark}${Z}' db"`);
  });
  it.each(["\n", " ", "\\\n"])("every other key, over %j (item 16)", (mark) => {
    const value = `${A}${mark}${Z}`;
    hiddenEverywhere(`curl "https://h.invalid/x?token=${value}" go`, `curl 'https://h.invalid/x?v=1&token=${value}' go`, `sh -c "curl https://h.invalid/x?token=\\"${value}\\" h"`);
    for (const key of ["password: ", "MYSQL_PWD=", "DB_PASSWORD=", "db.passwd=", "tool --password=", "&& mysql -p", "tool --token "]) hiddenEverywhere(`x ${key}"${value}" go`, `sh -c "x ${key}'${value}' go"`, `${key.replace("&& ", "")}'${value}' go`);
  });
  it("a MYSQL_PWD value that starts with a slash (item 17)", () => {
    hiddenEverywhere(`MYSQL_PWD=/${A} mysql`, `export MYSQL_PWD=/${SLASH}`, `sh -c "MYSQL_PWD=/${A} mysql"`, `env MYSQL_PWD=/${A} mysql`, `docker exec -e MYSQL_PWD=/${A} c x`, `export MYSQL_PWD=/${A}; mysql db`);
  });
  it.each([";", "|", "&", "(", ")", "[", " ", "\n"])("curl's values in escaped quotes with %j (item 18)", (mark) => {
    const value = `${A}${mark}${Z}`;
    hiddenEverywhere(`sh -c "curl -u \\"bob:${value}\\" https://h.invalid"`, `sh -c "curl --user \\"bob:${value}\\" https://h.invalid"`, `sh -c "curl -H \\"Authorization: Bearer ${value}\\" https://h.invalid"`, `sh -c "curl -H \\"X-Api-Key: ${value}\\" https://h.invalid"`);
  });
});

describe("the row beside the shared redactor (criteria 1 to 5)", () => {
  const VALUES = [
    `psql "${address(`${A};${Z}`, "postgres")}"`, `git clone "${address(`${A};${Z}`)}"`, `curl "https://h.invalid/x?token=${A};${Z}"`, `curl -H "Authorization: Bearer ${A};${Z}" h`, `tool --password "${A};${Z}"`, `mysql -p"${A};${Z}"`, `PGPASSWORD="${A};${Z}" psql`,
  ];
  it("hides them in more pieces than are placed, behind the print limit and beside withheld lines (items 7 and 8)", () => {
    for (const value of VALUES) hiddenEverywhere(`${"tool --token abcdefgh1; ".repeat(100)}${value}`, `${value}; ${"tool --token abcdefgh1; ".repeat(200)}`);
    hiddenEverywhere(`${VALUES[0]}; ${"echo aaaaaaa; ".repeat(1_300)}`, `${VALUES[0]}; echo ${"w ".repeat(2_100)}`);
    const block = ["-----BEGIN PRIVATE", " KEY-----\nabcd\n-----END PRIVATE", " KEY-----"].join("");
    for (const value of VALUES) hiddenEverywhere(`echo '${block}'; ${value} && echo '${block}'; ${value}`);
  });
  it.each([["a dollar bracket", "$(", ")"], ["backquotes", "`", "`"]])("hides them in %s that stands in double quotes (items 9 and 10)", (_name, open, close) => {
    for (const value of VALUES) hiddenEverywhere(`OUT="${open}${value}${close}"`, `sh -c "${open}${value.replaceAll('"', "'")}${close}"`, `eval "${open}${value.replaceAll('"', "'")}${close}"`, `echo ${open}${value}${close} | sh`);
  });
  it("hides one behind another statement's open call, and up to where the shell ends it (items 11 and 12)", () => {
    hiddenEverywhere(`echo "crypt(a"; sh -c './a.sh --password "${A};${Z}"'`, `tool "--password=${A})"`);
    expect(printed(`sh -c "tool --token ${A};)"`)).toBe(`sh -c "tool --token ${H};)"`);
  });
  it.each(['echo "a\\.b"; ', 'echo "a\\\\b"; ', "a=(1 2); ", "echo $#; ", "echo a #b\n", 'echo "a"#b; ', "echo case esac alias; ", "echo '`'; ", "echo $\\\n(date); ", "for x in a b; do echo $x; done; ", "f() { date; }; ", "[[ a < b ]] && ", "cat <<-E > f\n\tx\n\tE\n", 'V="$(cat <<E\nit\'s\nE\n)"; '])("hides them behind %j (item 13)", (lead) => {
    for (const value of VALUES) hiddenEverywhere(`${lead}${value}`);
  });
  it.each([
    ["1, a literal dollar sign", `mysql -p '$${A}'`], ["5, an address with a token alone", `git clone https://${SLASH}@h.invalid/r.git`], ["12, mysql's quoted argument in a quoted command", `sh -c "mysql '-p${A};${Z}' db"`],
    ["13, a slash and two blanks", `git clone "https://bob:${A}/a b;c d;;${Z}@h.invalid/r"`], ["13, a slash and a doubled operator", `sh -c "git clone 'https://bob:${A}/&&${Z}@h.invalid/r'"`],
    ...["port", "%NAME%", "{{name}}", "<name>", "XXXX"].map((name): [string, string] => [`14, a placeholder port ${name}`, `git clone "https://bob:${name}/${Z}@h.invalid/r"`]),
    ["15, a substitution's opening in single quotes", `mysql -p '${A}$(x)${Z}'`], ["16, between two backquoted commands", `echo \`date\`; ${VALUES[0]}; echo \`date\``], ["16, a backquote in single quotes", `mysql -p '${A}\`${Z}'`],
    ["19, a substitution whose output is run", `sh -c "x=$(${VALUES[0]})"`], ["20, beside a comment in a substitution", `x=$(${VALUES[0]} # c\n)`],
    ["24, behind an npx command", `npx a "b" && psql "${address(`${A} ${Z}`, "postgres")}" && git clone "${address(OPERATOR)}"`],
    ["a written line break in a quoted value of a capture (GitLab #4004)", `V=$(mysql -p"${A}\\\n  ${Z}" db)`], ["the same in quotes (GitLab #4004)", `V="$(mysql -p"${A}\\\n  ${Z}" db)"`],
  ])("hides item %s of GitLab #3895", (_name, script) => {
    hiddenEverywhere(script);
  });
});

// Criterion 5: scripts of several commands, in every order of their constructs, each value in quotes. One test per shell wrapper, so no
// single test nears the 30 s limit on a slow hosted runner (GitLab #4379); the same scripts are judged, and the last test holds their total.
const generatedLeads = ["", "# it's\n", "cat <<E\n5\" x\nE\n", "x=$((1+2)); ", "case a in a) true;; esac; ", "sudo -E ", "timeout 5 ", "A=$(date) "];
const generatedShells: [string, (command: string) => string][] = [
  ["plain", (c) => c], ["in parentheses", (c) => `(${c})`], ["in a substitution", (c) => `V=$(${c})`], ["in a substitution in double quotes", (c) => `V="$(${c})"`],
  ["for sh -c in double quotes", (c) => `sh -c "${c.replace(/["\\$`]/g, "\\$&")}"`], ["for eval in double quotes", (c) => `eval "${c.replace(/["\\$`]/g, "\\$&")}"`],
  ["piped to sh", (c) => `echo '${c.replaceAll("'", `'\\''`)}' | sh`], ["in a here-document for sh", (c) => `sh <<'E'\n${c}\nE\n`],
];
const generatedMarks = [";", "|", "&", "(", ")", "]", "<", " ", "\n", "/;", "#", "'", "`x`", "$(x)"];
const generatedKeys: ((v: string) => string)[] = [
  (v) => `mysql -p"${v}" db`, (v) => `mysql -p "${v}" db`, (v) => `tool "--password=${v}" x`, (v) => `psql "${address(v, "postgres")}"`, (v) => `git clone "${address(v)}" d`, (v) => `curl -u "bob:${v}" h`, (v) => `curl -H "X-Api-Key: ${v}" h`, (v) => `curl "https://h.invalid/x?token=${v}"`, (v) => `DB_PASSWORD="${v}" x`, (v) => `tool "https://h.invalid/x?token=${v}"`,
];
let generatedJudged = 0;
it.each(generatedShells.map(([name], j) => [j, name] as const))("ends no value in quotes earlier than the shared redactor does, in generated scripts, wrapper %i (%s)", (j) => {
  const [, shell] = generatedShells[j]!;
  const leaks: string[] = [];
  let judged = 0;
  for (const [i, lead] of generatedLeads.entries()) for (const [k, mark] of generatedMarks.entries()) for (const [n, key] of generatedKeys.entries()) {
    const other = generatedKeys[(i + j + k + n) % generatedKeys.length]!(`${A}${generatedMarks[(k + n) % generatedMarks.length]!}${Z}`);
    const script = n % 2 === 0 ? `${lead}${shell(key(`${A}${mark}${Z}`))}; ./next.sh; ${other}` : `${other}; ./next.sh; ${lead}${shell(key(`${A}${mark}${Z}`))}`;
    const [shown, shared] = [printed(script), redactSecrets(script)];
    for (const part of [A, Z]) {
      if (shared.includes(part)) continue;
      judged++;
      if (shown.includes(part)) leaks.push(script);
    }
  }
  generatedJudged += judged;
  expect(leaks).toEqual([]);
});
it("judges more than 5,000 generated scripts' values across the shell wrappers", () => {
  expect(generatedJudged).toBeGreaterThan(5_000);
});

// Where what receives a value is not known to take it as data, the row is main's. In each of these a value, or part of one, prints, as on
// main: the forms put to the operator on GitLab #4088.
describe("a value whose receiver is not certain prints as on main", () => {
  const W = `-p "${SLASH}"`; // behind mongo, a client that the shared redactor does not read
  it.each([
    ["the script's own function or alias", [`mongo() { sh -c "$2"; }; mongo ${W}`, `mongo() { command mongo "$@"; }; mongo ${W}`, `alias mongo='mongo --quiet'\nmongo ${W}`, `function mongo { x "$@"; }; mongo ${W}`, `. ./lib.sh; mongo ${W}`, `PATH=./bin:$PATH; mongo ${W}`, `set -ex; mongo ${W}`]],
    ["a variable, or an output, in a command's place", [`$SUDO mongo ${W}`, `MONGO=mongo; $MONGO ${W}`, `$(which mongo) ${W}`]],
    ["a command that is not listed", [`tmux new mongo ${W}`, `retry mongo ${W}`, `tool --url="${address(SLASH, "postgres")}"`, `prisma migrate --url "${address(SLASH, "postgres")}"`, `cqlsh ${W}`, `redis-cli -a "${SLASH}"`, `sqlcmd -P "${SLASH}"`, 'tool -p "quartz/lime"']],
    ["an option that is not listed", [`sudo -s mongo ${W}`, `docker run --gpus all mongo mongo ${W}`, `runuser x mongo ${W}`]],
    ["a package runner or a container started some other way", [`yarn mongo ${W}`, `yarn run mongo ${W}`, `pnpm mongo ${W}`, `npm run mongo -- ${W}`, `npx mongo ${W}`, `npm exec -- mongo ${W}`, `wait-on tcp:1 -- mongo ${W}`, `strace -f mongo ${W}`, `docker container run img mongo ${W}`, `docker run x mongo ${W}`, `docker compose run db mongo ${W}`, `kubectl run x --image mongo -- mongo ${W}`]],
    ["a text that echo or a here-document hands on", [`echo mongo ${W} | sh`, `cat <<E | sh\nmongo ${W}\nE\n`, `./tool <<E\nmongo ${W}\nE\n`]],
    ["a text for a shell that holds a variable, or words behind it", [`sh -c "mongo -p '${SLASH}' $DB"`, `su -c mongo ${W}`, `sh -c "git -C "a b" clone '${address(SLASH)}'"`]],
    ["a variable that the script names again, or whose value holds a blank or an operator", [`U="${address(SLASH, "postgres")}"; psql "$U"`, `DATABASE_URL="${address(OPERATOR, "postgres")}" node a.js`, `X_PWD=/${A}; $X_PWD`, `MYSQL_PWD=/${A}; echo "$MYSQL_PWD"`]],
    ["a script that no shell reads whole, or two shells read apart", [`echo 5" ; mongo ${W}`, `mongo -p $'${A}\\'${Z}/'`]],
    ["a connection string with a blank for an unlisted command, which is not known to take it as data", [`node a.js "postgres://bob:${A} ${Z}@h.invalid/d"`]],
    ["a connection string with a blank in a variable, which a program can read and run", [`DATABASE_URL="postgres://bob:${A} ${Z}@h.invalid/d" node a.js`, `export DATABASE_URL="postgres://bob:${A} ${Z}@h.invalid/d"`]],
    ["a small-letter MYSQL_PWD value behind a slash, which reads as a path", ["MYSQL_PWD=/quartz/lime node a.js", "export MYSQL_PWD=/quartz/lime"]],
    ["a query value over a line break for an unlisted command, which is not known to take it as data", [`node a.js "https://h.invalid/x?token=${A}\n${Z}"`]],
  ])("%s", (_name, scripts) => {
    for (const script of scripts) {
      expect.soft(printed(script), script).toBe(without(() => printed(script)));
      expect.soft(printed(script), script).toMatch(new RegExp(`${A}|${Z}|quartz/lime`));
    }
  });
});

// Review findings 545-R3-1, 545-R3-2 and 545-R3-3, and the shapes beside them. Each runs the program that stands behind the value.
describe("a script the reader cannot read as the shell runs it prints the program as on main", () => {
  const P = "./r1.sh";
  const C = `mongo -p "a/;${P}"`;
  const git = (call: string): string => `git ${call} "${address(`a/;${P};b`, "https", "h")}" ./repo`;
  const tick = ["`", String.raw`mongo -p \"a\\\";./r1.sh;\\\"\"`, "`"].join("");
  it.each([
    // 545-R3-1
    ["a brace in single quotes in a default", `mongo -p \${P:-'a}b'} && ${P} # don't`],
    ["a JSON default behind mysql's attached flag", `mysql -p\${P:-'{"a":1}'} x; ${P}; cat <<E\nit's\nE\n`],
    ["braces inside double quotes", `{ mongo -p "\${P%'"'}"; } && ${P} # 5"`],
    ["a dollar-quoted default with an escaped apostrophe", `mongo -p \${P:-$'a\\'}b'} && ${P} # don't`],
    ["a default in a default", `mongo -p \${Q:-\${P:-'a}b'}} && ${P} # don't`],
    ["backquotes with an escaped double quote in a here-document for a shell", `sh <<E\n${tick}\nE\n`],
    ["the same in a here-document for another command", `cat <<E\n${tick}\nE\n`],
    ["the same in a default in double quotes", `echo "\${P:-${tick}}"`],
    // 545-R3-2
    ["for PATH in", `for PATH in ./alt:/bin; do ${C}; done`],
    ["select PATH in", `select PATH in ./alt:/bin; do ${C}; done`],
    ["read PATH", `read PATH < f; ${C}`],
    ["printf -v PATH", `printf -v PATH %s ./alt:/bin; ${C}`],
    ["mapfile PATH", `mapfile -t PATH < f; ${C}`],
    ["for PATH in before a database's address", `for PATH in ./alt:/bin; do psql "${address(`a/;${P}`, "postgres")}"; done`],
    ["export of a name held in a variable", `export $VARS; ${C}`],
    ["read into a name held in a variable", `read $V < f; ${C}`],
    ["declare of one", `declare "$K=./alt"; ${C}`],
    ["typeset of one", `typeset $K=./alt; ${C}`],
    ["local of one", `f() { local $K=./alt; ${C}; }; f`],
    ["readonly of one", `readonly $K=./alt; ${C}`],
    ["printf -v of one", `printf -v "$V" %s ./alt; ${C}`],
    ["printf whose first argument is a variable", `printf $FLAGS ./alt; ${C}`],
    ["mapfile into one", `mapfile -t "$V" < f; ${C}`],
    ["getopts into one", `getopts p: $V; ${C}`],
    ["read of one behind command", `command read "$V" < f; ${C}`],
    ["builtin eval", `builtin eval ":;$DEFS"; ${C}`],
    ["an interactive shell", `ENV=./l.sh sh -ic '${C}'`],
    ["a login shell", `HOME=. bash -lc '${C}'`],
    ["an interactive shell with the option apart", `HOME=. bash -i -c '${C}'`],
    // 545-R3-3
    ["git pull --upload-pack", git("pull --upload-pack")],
    ["git push --receive-pack", git("push --receive-pack")],
    ["git push --exec", git("push --exec")],
  ])("%s", (_name, script) => {
    expect(printed(script)).toBe(without(() => printed(script)));
    expect(printed(script)).toContain(P);
  });
  it("still hides behind a setter whose names are written", () => {
    for (const lead of [`export A="$B" C=$(date); `, "read -r LINE < f; ", `printf '%s\\n' "$X"; `, `printf -v OUT %s "$X"; `, "echo $PATH ${PATH}; ", `echo "\${P:-x}" \`echo \\"a\\"\`; `]) hiddenEverywhere(`${lead}mysql -p "${SLASH}" x`);
  });
});

// Review finding 545-S5-1: the run holds a credential, and a script writes it without quote marks over a character where the shell ends the
// word. Main's HTML masks the whole of it when the client's tree has an entry of that name, so part of it must not print here.
describe("a credential the run holds that runs past the shell's word", () => {
  afterEach(() => vi.unstubAllEnvs());
  // The first part is shorter than what the shared redactor takes for a password by itself, so main's row prints the whole.
  const FRONT = A.slice(0, 7);
  const BACK = Z.slice(0, 4);
  const reports = (entry: string | undefined, ...scripts: string[]): Record<string, string> => {
    const finding = row(...scripts);
    const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding], meta);
    recordMaskedNames(document, new Map(entry === undefined ? [] : [[entry, redactedPath(entry)]]));
    return { finding: finding.evidence, document: JSON.stringify(document), html: buildHtml(document), sarif: JSON.stringify(toSarif([finding], { coverage: [{ module: "M3", status: "ran" }] } as never)) };
  };
  const SHAPES: [string, string, (held: string) => string][] = [
    ...[";", "&", " ", "|"].map((mark): [string, string, (held: string) => string] => [`a client's flag over ${JSON.stringify(mark)}`, `${FRONT}${mark}${BACK}`, (held) => `mongo -p ${held} app`]),
    ["MYSQL_PWD", `${FRONT};${BACK}`, (held) => `MYSQL_PWD=${held} mysql app`],
    ["an address whose password starts with a slash", `${FRONT}&${BACK}`, (held) => `git clone https://bob:/${held}@h.invalid/r`],
  ];
  it.each(SHAPES)("is hidden whole: %s", (_name, held, script) => {
    vi.stubEnv("APP_DB_PASSWORD", held);
    for (const entry of [held, `${held}.txt`, undefined]) {
      // Alone, and with a script that holds no value, before and behind it.
      for (const scripts of [[script(held)], [script(held), "node a.js"], ["node a.js", script(held)], [script(held), script(held)]]) {
        for (const [place, text] of Object.entries(reports(entry, ...scripts))) {
          const where = `${place}, tree entry ${entry ?? "none"}, ${scripts.length} script(s)`;
          expect.soft(text, where).toContain("postinstall");
          for (const part of [FRONT, BACK]) expect.soft(text, where).not.toContain(part);
        }
      }
    }
    expect(printed(script(held))).toContain(H);
  });
  it("prints what stands around it, and a credential beside no hidden value as on main", () => {
    const held = `${FRONT};${BACK}`;
    vi.stubEnv("APP_DB_PASSWORD", held);
    expect(printed(`mongo -p ${held} app && ./x.sh`)).toBe(`mongo -p ${H} app && ./x.sh`);
    const beside = `mongo -p "${SLASH}" && ./tool ${held}`;
    expect(printed(beside)).toBe(`mongo -p "${H}" && ./tool ${held}`);
    expect(without(() => printed(beside))).toContain(`./tool ${held}`);
  });
  it("still prints as on main what stands behind a first part that the shared redactor hides by itself", () => {
    vi.stubEnv("APP_DB_PASSWORD", `${A};${Z}`);
    const script = `mongo -p ${A};${Z} app`;
    expect(printed(script)).toBe(`mongo -p ${H};${Z} app`);
    expect(printed(script)).toBe(without(() => printed(script)));
  });
  it("looks for one at most once for each character of the row", () => {
    const held = "q".repeat(9);
    vi.stubEnv("APP_DB_PASSWORD", held);
    const search = String.prototype.indexOf;
    let searches = 0;
    String.prototype.indexOf = function (this: string, ...args: [string, number?]): number {
      if (args[0] === held) searches++;
      return search.apply(this, args);
    };
    try {
      row(`mongo -p "${SLASH}" ${"q".repeat(3_000)}`);
    } finally {
      String.prototype.indexOf = search;
    }
    expect(searches).toBeGreaterThan(1_000);
    expect(searches).toBeLessThanOrEqual(4_001);
  });
});

// The two properties, over generated scripts. Each piece of a value and each program is a name of its own, so where one prints is counted.
let seed = 1;
const random = (): number => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
};
const pick = <T>(from: readonly T[]): T => from[Math.floor(random() * from.length)]!;
let names = 0;
const piece = (): string => `${pick(["Qa", "zu", "Lm"])}${pick(["rtz", "imo", "Vel"])}${100 + names++}q`;
const NAMES = /(?:Qa|zu|Lm)(?:rtz|imo|Vel)\d+q|run\d+\.sh/g;
const times = (text: string, name: string): number => text.split(name).length - 1;
const joint = (): string => pick(["", "", "/", " ", ";", "/;", "\n", "|", "&", "(", "<", ",", "#", "`x`", "$(x)", "@", " /", "?", ":", "$X"]);
const value = (): string => piece() + joint() + piece() + (random() < 0.3 ? joint() + piece() : "");
const query = (): string => Array.from({ length: Math.floor(random() * 4) }, (_, i) => `${i === 0 ? "?" : "&"}${pick(["token", "sig", "v", "user", "pwd", "X-Amz-Signature", "api_key", "path"])}=${pick([piece, value, () => `${piece()}/${piece()}`])()}`).join("");
const url = (): string => `${pick(["https", "postgres", "redis", "git+https"])}://${pick([() => `bob:${value()}@`, () => `bob:${value()}@`, () => ""])()}${pick(["h.co", "h.co:8443", "db"])}${pick(["", "/r.git", `/a/${piece()}`])}${query()}`;
const quoted = (text: string): string => pick([`"${text}"`, `'${text}'`, `"${text}"`, text, `\\"${text}\\"`]);
const inDouble = (text: string): string => text.replace(/["\\$`]/g, "\\$&");
const surround = (command: string): string => pick([
  () => command, () => command, () => `V="$(${command})"`, () => `V="\`${command}\`"`, () => `V=$(${command})`, () => `sh -c "${inDouble(command)}"`, () => `cat <<E | ${pick(["sh", "./tool"])}\n${command}\nE\n`, () => `./tool <<'E'\n${command}\nE\n`, () => `echo "${inDouble(command)}" | sh`, () => `# it's\n${command}`, () => `f() { ${command}; }; f`,
])();
const scriptOf = (command: () => string): string => {
  names = 0;
  let script = surround(command());
  while (random() < 0.4) script += pick([" && ", "; ", "\n"]) + surround(command());
  return script;
};
const COMMANDS = (): string => pick([
  () => `curl ${quoted(url())}`, () => `wget -q ${quoted(url())} -O ${piece()}`, () => `psql ${quoted(url())}`, () => `redis-cli -u ${quoted(url())}`, () => `git clone ${quoted(url())} src/${piece()}`, () => `npm i ${quoted(url())}`, () => `./tool ${quoted(url())}`, () => `tool --url=${quoted(url())}`,
  () => `mysql -h h -p ${quoted(value())} ${piece()}`, () => `mysql -p${quoted(value())} x`, () => `docker login -u b -p ${quoted(value())}`, () => `U=${quoted(url())} node a.js`, () => `x ${pick(["pwd", "dbPwd", "api_key", "password"])}${pick(["=", ": "])}${quoted(value())}`, () => `curl -H ${quoted(`Authorization: Bearer ${value()}`)} ${quoted(url())}`, () => `cat src/${piece()}/secret-${piece()}.json token/${piece()}`,
])();

describe("the two properties of the row", () => {
  it("without the reader is the row that main's own code makes", () => {
    seed = 4_088;
    const rows = Array.from({ length: 1_500 }, () => without(() => row(scriptOf(COMMANDS)).evidence));
    // The digest of the same scripts' rows, made with src/scan/supply-chain.ts of 25f302c4, the commit this change starts from.
    expect(createHash("sha256").update(JSON.stringify(rows)).digest("hex")).toBe("86cc3d30ec568df98e17a9e206d3dc0282f4ac581bac350c89e7466421d2029e");
  });

  // P1. The HTML masks names in a sentence once more, so it is made here as a client's is (545-S2-1).
  it.each([1, 2, 3, 4, 5, 6])("prints nothing that main hides, in the finding, the HTML and the SARIF (scripts from %i)", (start) => {
    seed = start;
    let judged = 0;
    let fewer = 0;
    const worse: string[] = [];
    for (let i = 0; i < 150; i++) {
      const scripts = [scriptOf(COMMANDS), ...(i % 8 === 0 ? [scriptOf(COMMANDS)] : [])];
      const [now, main] = [delivered(...scripts), without(() => delivered(...scripts))];
      for (const name of new Set(scripts.join("\n").match(NAMES))) for (const place of ["finding", "html", "sarif"] as const) {
        judged++;
        const [shown, before] = [times(now[place], name), times(main[place], name)];
        if (shown > before) worse.push(`${place} ${name}: ${JSON.stringify(scripts)}`);
        if (shown < before) fewer++;
      }
    }
    expect(worse).toEqual([]);
    expect(judged).toBeGreaterThan(1_500);
    expect(fewer).toBeGreaterThan(50);
  });

  it.each([
    ["a query behind a login with a blank, in a capture in quotes", (login: string) => `V="$(curl "https://bob:${login}@h.co/x?token=Qartz1q&sig=zuimo2q")"`],
    ["the same in backquotes", (login: string) => `V="\`psql "postgres://bob:${login}@h.co/x?pwd=Qartz1q&user=zuimo2q"\`"`],
    ["a query value's end in a here-document", (login: string) => `./tool <<E\ncurl "https://bob:${login}@h.co/x?token=Qartz1q|zuimo2q@b"\nE\n`],
  ])("keeps hidden in the HTML what main's HTML hides: %s", (_name, script) => {
    for (const mark of [" ", ";", "<", "(", "/ "]) {
      const text = script(`${A}${mark}${Z}`);
      const main = without(() => delivered(text).html);
      for (const name of ["zuimo2q", "Qartz1q"]) if (!main.includes(name)) expect.soft(delivered(text).html, text).not.toContain(name);
    }
  });

  // P2. In each of these a program stands where a value can, and something runs it, or may. Main's row decides what prints: the shared
  // redactor's own hiding is the one other reason for a program to be missing.
  const HOLDS: ((program: string) => string)[] = [(p) => `a/;${p}`, (p) => `a ;${p}`, (p) => `ab\n${p}`, (p) => `a/;${p};b`, (p) => `$(${p})`, (p) => `a\${X:-$(${p})}b`, (p) => `a|${p}`, (p) => p];
  const login = (held: string, scheme = pick(["postgres", "https"])): string => `${scheme}://bob:${held}@h.co/d`;
  const CLIENTS = ["mysql", "mongo", "git", "psql"];
  const call = (client: string, held: string): string => (client === "git" ? `git clone "${login(held)}"` : client === "psql" ? `psql "${login(held)}"` : `${client} -p "${held}"`);
  const RUNS: ((held: string) => string)[] = [
    // A name of the script's own (545-R1-3, 545-R2-1), wherever it is defined.
    ...[
      '{ sh -c "$2"; }', '{ "$2"; }', '{ a=$2; $a; }', '{ a=("$@"); sh -c "${a[1]}"; }', '{ while getopts p: o; do eval "$OPTARG"; done; }', '{ for a do sh -c "$a"; done; }', '{ : "${X:=$2}"; eval "$X"; }', '{ npm exec -c "$2"; }', '{ npx -c "$2"; }', `{ git -c alias.x='!eval' x "$2"; }`,
      '{ git submodule foreach "$2"; }', '{ echo "$2" | sh; }', '{ U="$2"; }; eval "$U"', '{ cat <<E | sh\n$2\nE\n}', '{ run "$@"; }; run() { eval "$2"; }', '{ node "$@"; }', '{ shift; "$@"; }', 'if true; then sh -c "$2"; fi', 'for a in 1; do sh -c "$2"; done', 'while true; do sh -c "$2"; break; done', 'case a in a) sh -c "$2";; esac', '( eval "$2" )',
    ].flatMap((body) => [(held: string) => pick(CLIENTS.map((client) => `${pick([`${client}() ${body}`, `function ${client} ${body}`, `eval '${client}() ${body.replaceAll("'", `'\\''`)}'`])}; ${call(client, held)}`))]),
    (held) => `${call("mysql", held)}; alias mysql='sh -c'\n${call("mysql", held)}`, (held) => `. ./lib.sh; ${call(pick(CLIENTS), held)}`, (held) => `source ./lib.sh && ${call(pick(CLIENTS), held)}`, (held) => `PATH=./bin:$PATH ${call(pick(CLIENTS), held)}`, (held) => `eval "$DEFS"; ${call(pick(CLIENTS), held)}`,
    // A variable that is run (545-R1-2, 545-R2-2), or that stands for the command (545-R2-5).
    ...['eval "echo $V"', 'sh -c "echo $V"', '$V', 'ssh h "$V"', 'trap "$V" EXIT', 'npx -c "$V"', "node $V", 'su -c "$V"', 'watch "$V"', './runall "$V"', "sudo $V", 'printf %s "$V" | sh', 'parallel ::: "$V"', "make -f $V"].map((use) => (held: string): string => `${pick(["V", "X_PWD", "MYSQL_PWD", "DATABASE_URL"]).replace(/.+/, (name) => `${pick(["", "export "])}${name}="${pick([held, login(held)])}"; ${use.replaceAll("V", name)}`)}`),
    ...["for C in ./runall; do", 'read C < f; for x in 1; do', "printf -v C ./runall; for x in 1; do", "mapfile C < f; for x in 1; do", "select C in ./runall; do"].map((set) => (held: string): string => `C=mysql; ${set} $C -p "${held}"; done`),
    // A command that is not listed (545-R1-4, 545-R2-4), and a client's name that is not the command (545-R1-1).
    ...['"--password=@"', '--password "@"', '--pwd="@"', 'pwd="@"', 'dbPwd="@"', 'pwd: "@"', 'dbPwd: "@"', 'api_key="@"', 'DB_PASSWORD="@"', '-H "X-Key: @"', '"https://h.co/x?token=@"', '-p "@"', '-u "bob:@"'].map((form) => (held: string): string => `${pick(["./runall", "tmux new", "retry", "watch"])} ${form.replace("@", () => held)}`),
    (held) => `./runall "${login(held)}"`, (held) => `./runall --url="${login(held)}"`, (held) => `tmux new ${call(pick(CLIENTS), held)}`,
    ...["npm exec --package mongo -- node -p @", "npm exec --foo mongo -- node -p @", "pnpm --filter mongo exec node -p @", "yarn dlx -p mongo node -p @", "kubectl run mongo --image mongo -- node -p @", "kubectl exec mongo -c mongo -- node -p @", "buildah run login -- sh -p @", "docker run -uroot mongo sh -p @", "sudo -Hu mysql bash -p @", "sudo -Hu mysql mkdir -p @", "env -vu mysql sh -p @", "flock -xw 5 mysql sh -p @", "exec -ca mysql bash -p @", "runuser -u mysql -- bash -p @", "strace -u mysql bash -p @", "sudo --login-class mysql bash -p @", "docker exec --cidfile mysql sh -p @", "foo -u mysql -p @", "foo mongo node -p @", "sudo -s mysql -p @", "find . -exec bash -p @ \\;", "npx mysql -p @"]
      .map((form) => (held: string): string => form.replace("@", () => `"${held}"`)),
  ];
  // The same, where a value with no operator in it is one word that nothing runs.
  const RUNS_BEHIND_OPERATOR: ((held: string) => string)[] = [
    // A text for a shell, as the shell that reads it ends it.
    (held) => `sh -c "mysql -p ${held.replaceAll(/[$`]/g, "\\$&")}"`, (held) => `eval mysql -p "${held}"`, (held) => `ssh h mysql -p "${held}"`, (held) => `echo 'mysql -p ${held}' | sh`, (held) => `echo 'mysql -p ${held}' > f; . ./f`, (held) => `cat <<E | sh\nmysql -p ${held}\nE\n`, (held) => `./runall <<E\npsql "${login(held)}"\nE\n`, (held) => `mysql -p ${held}`, (held) => `git clone https://bob:${held}`, (held) => `f() { echo mysql -p "${held}"; }; eval "$(f)"`,
    (held) => `X="${login(held)}" ./runall`, (held) => `sh -c 'eval "$1"' _ "${login(held)}"`, (held) => `sh -c "mysql -p '$Q${held}'"`, (held) => `tar xf a --to-command="${login(held, "http")}"`,
  ];
  it("hides no program that main prints, unless the shared redactor hides it", () => {
    seed = 4_088_545;
    const lost: string[] = [];
    let judged = 0;
    for (let round = 0; round < 24; round++) for (const [i, runs] of [...RUNS, ...RUNS_BEHIND_OPERATOR].entries()) {
      const program = `./run${round * 1_000 + i}.sh`;
      const before = pick(["", "", "", "# it's\n", 'echo 5\\"; ', "cat <<E\nit's\nE\n", "x=$((1+2)); ", `mysql -p "Qartz1q/;x"; `, "sudo -E ", "true && "]);
      const held = pick(i < RUNS.length ? HOLDS : HOLDS.slice(0, -1))(program);
      const script = pick([(t: string) => t, (t: string) => t, (t: string) => `(${t})`, (t: string) => `OUT="$(${t})"`, (t: string) => `${t} || ${call("mysql", "Qartz1q;zuimo2q")}`])(`${before}${runs(held)}`);
      const [now, main] = [printed(script), without(() => printed(script))];
      judged++;
      if (times(now, program) < times(main, program) && times(redactSecrets(script), program) >= times(main, program)) lost.push(script);
    }
    expect(lost).toEqual([]);
    expect(judged).toBeGreaterThan(2_000);
  });
});

describe("the reader's bounds", () => {
  const sure = (script: string): number => installScriptValues(script, []).length;
  it("reads no script as certain that passes one", () => {
    expect(sure(`${"(".repeat(20)}mysql -p "${SLASH}"${")".repeat(20)}`)).toBe(1);
    expect(sure(`mysql -p "${SLASH}"; ${"(".repeat(40)}true${")".repeat(40)}`)).toBe(0);
    expect(sure(`${"sudo ".repeat(20)}mysql -p "${SLASH}"`)).toBe(1);
    expect(sure(`${"sudo ".repeat(40)}mysql -p "${SLASH}"`)).toBe(0);
    expect(sure(`mysql -p "${SLASH}"; echo "`)).toBe(0);
    expect(printed(`mysql -p "${SLASH}"; ${"(".repeat(40)}true${")".repeat(40)}`)).toBe(without(() => printed(`mysql -p "${SLASH}"; ${"(".repeat(40)}true${")".repeat(40)}`)));
  });
  // The work is counted, not timed: the characters read into words (each is pushed onto the word's lists), and those the shared redactor is
  // given. Three sizes, because one doubling can hide a square.
  const pushes = (script: string): number => {
    const push = Array.prototype.push;
    let count = 0;
    Array.prototype.push = function (this: unknown[], ...items: unknown[]): number {
      count += items.length;
      return push.apply(this, items);
    };
    try {
      installScriptValues(script, []);
    } finally {
      Array.prototype.push = push;
    }
    return count;
  };
  const nested = (levels: number, opening: string) => (length: number): string => {
    let text = `mysql -p "a/b" ${"x ".repeat(length / 2)}`;
    for (let level = 0; level < levels; level++) text = `${opening}cat <<'E${level}'\n${text}\nE${level}\n`;
    return text;
  };
  type Shape = [string, (length: number) => string];
  it.each<Shape>([
    ...["$(", "`", '"', "'", "(", "{ ", "${", 'sh -c "', 'eval "', "echo ", "sudo ", "tmux new mysql ", "<<E\n", "$((", "eval eval x ", "alias a=b ", 'tool --pwd "a', "git clone https://a:b ", 'f() { x "$@"; }; f -p a/b; ', "A=1 ", "find . -exec "].map((text): Shape => [JSON.stringify(text), (length) => text.repeat(length / text.length)]),
    // 545-S1-1, 545-R2-3 and 545-S2-2.
    ["here-documents in each other behind openings", nested(4, "$($($($(")], ["here-documents in each other", nested(5, "")],
    ["one address with many query values", (length) => `./tool "https://h.co/x?${"pwd=;&".repeat(length / 6)}"`], ["the same behind a database's address", (length) => `./tool "postgres://a:b;c@h.co/x?${"pwd=;&".repeat(length / 6)}"`], ["the same for a listed client", (length) => `curl "https://h.co/x?${"pwd=;&".repeat(length / 6)}"`],
    ["a long variable used many times as a command", (length) => `C="mysql ${"x ".repeat(length / 4)}"; ${"$C; ".repeat(length / 8)}`], ["the same inside a function", (length) => `C="mysql ${"x ".repeat(length / 4)}"; f() { ${"$C; ".repeat(length / 8)}}; f`],
  ])("reads %s in work that grows with the length", (_name, script) => {
    const cost = [4_000, 8_000, 16_000].map((length) => pushes(script(length)) + pushes(`${script(length)} "`));
    for (const [i, work] of cost.entries()) expect.soft(work, `${4_000 * 2 ** i} characters`).toBeLessThan(200 * 4_000 * 2 ** i);
    expect(cost[2]! / Math.max(cost[1]!, 8_000)).toBeLessThan(2.6);
    expect(cost[1]! / Math.max(cost[0]!, 4_000)).toBeLessThan(2.6);
  });
});

// Review finding 520-R2-1: two rules of the shared redactor's own mark reader that no test held.
describe("the shared redactor's reading of quote marks", () => {
  it("takes the apostrophe of a contraction for no mark", () => {
    expect(redactSecrets(`echo it's; mysql -p '${SLASH}' app`)).toBe(`echo it's; mysql -p '${H}' app`);
  });
  it("looks through at most 64 open marks at each step", () => {
    const search = Array.prototype.lastIndexOf;
    let longest = 0;
    Array.prototype.lastIndexOf = function (this: unknown[], ...args: [unknown, number?]): number {
      longest = Math.max(longest, this.length);
      return search.apply(this, args);
    };
    try {
      redactSecrets(`${'$("'.repeat(500)} mysql -p "${SLASH}" app`);
    } finally {
      Array.prototype.lastIndexOf = search;
    }
    expect(longest).toBeGreaterThan(32);
    expect(longest).toBeLessThanOrEqual(65);
  });
});
