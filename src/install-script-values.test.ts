import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { installScriptValues } from "./scan/install-script-values.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";

// GitLab #4088: a password in an install script is hidden to where the command that takes it ends it, and what the script runs is
// printed. Shapes that stay printed on purpose are the "still prints" rows of src/install-script-quoted-values.test.ts. Every value
// here is made up and built from pieces, so this file holds no whole credential-shaped literal.
const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog9"].join("");
const H = "[REDACTED]";
const SLASH = `${A}/${Z}`;

const row = (text: string): Finding => checkInstallScripts([{ label: "package.json", scripts: { postinstall: text } }])[0]!;
const printed = (text: string): string => row(text).evidence.replace(/^.*?postinstall: /, "");
const meta: ReportMeta = {
  client: "Acme", subtitle: "Row review", date: "2026-12-31", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// The three places a row reaches a client: the finding, the rendered report and the SARIF export.
const hiddenEverywhere = (...scripts: string[]): void => {
  for (const script of scripts) {
    const finding = row(script);
    const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding], meta);
    const places = { finding: JSON.stringify(finding), html: buildHtml(document), sarif: JSON.stringify(toSarif([finding], { coverage: [{ module: "M3", status: "ran" }] } as never)) };
    for (const [place, text] of Object.entries(places)) {
      expect.soft(text, `${place}: ${script}`).toContain("postinstall");
      for (const part of [A, Z]) expect.soft(text, `${place}: ${script}`).not.toContain(part);
    }
  }
};
const address = (password: string, scheme = "https", host = "h.invalid/r.git"): string => `${scheme}://bob:${password}@${host}`;

describe("a password with a slash after a short flag (row A)", () => {
  it.each([
    "sudo -u root mysql", "sudo -E mysql", "sudo --user=root mysql", "env -i mysql", "env -u X A=b mysql", "time -p mysql", "timeout -k 5 10s mysql", "timeout --signal=KILL 10 mysql",
    "nice -n 10 mysql", "ls | xargs -n1 mysql", "npx cross-env A=b mysql", "cross-env A=b mysql", "if mysql", "until mysql", "while ! mysql", "A=$(date) mysql", 'A="$(date)" mysql', "ownwrapper --flag mysql",
    'mysql -u "$(whoami)"', "mysql -u $(whoami)", "mysql -h`hostname`", "mysql.exe", "gosu root mysql", "$(which sudo) mysql",
    "docker --config d login -u bob", "docker -H tcp://h login -u bob", "docker.exe login -u bob", "docker run --rm mysql mysql -h h", "docker run --rm -e A=b mysql:8 mysqldump -u root", "docker run --rm --entrypoint mysql x",
    "docker run --rm mysql", "docker compose run db mysql", "kubectl exec -it pod -- mysql -u root", "helm registry login h.invalid -u bob", "mongo h/db -u bob", "mongodump -h h -u bob", "expo login -u bob", "npx npm-cli-login -u bob",
    "twine upload dist/* -u bob", "crane auth login h -u bob", "oras login -u bob h", "ssh h mysql",
  ])("is hidden after %j", (command) => {
    hiddenEverywhere(...['"', "'", ""].map((q) => `${command} -p ${q}${SLASH}${q} app`));
    expect(printed(`${command} -p "${SLASH}" app && ./x.sh`)).toMatch(/ -p "\[REDACTED\]" app && \.\/x\.sh$/);
  });

  it("prints a substitution in it, and hides what stands around one", () => {
    expect(printed(`mysql -p "${A}/$(./x.sh)${Z}" app`)).toBe(`mysql -p "${H}$(./x.sh)${H}" app`);
    expect(printed(`mysql -p "${A}/\`./x.sh\`${Z}" app`)).toBe(`mysql -p "${H}\`./x.sh\`${H}" app`);
    hiddenEverywhere(`mysql -p $'${SLASH}'`, `sh -c 'mysql -p \\"${SLASH}\\" app'`, `mysql "-p" "${SLASH}"`);
  });

  // The script's own function or alias takes the name. Its value is data when all it does is call a client with it.
  it("is hidden for a function or an alias that hands it to a client, and printed for one that runs it", () => {
    for (const own of ['mysql() { command mysql -h db "$@"; }; ', 'function mysql { command mysql "$@"; }; ', "alias mysql='mysql -h db'\n"]) hiddenEverywhere(`${own}mysql -p "${SLASH}"`);
    for (const own of [
      'mysql() { sh -c "$2"; }; ', 'mysql() { "$2"; }; ', 'mysql() { a=$2; $a; }; ', 'mysql() { local a="$2"; sh -c "$a"; }; ', 'mysql() { shift; "$@"; }; ', 'mysql() { for a; do "$a"; done; }; ',
      'mysql() { run "$@"; }; run() { eval "$2"; }; ', 'mysql() { node "$@"; }; ', 'mysql() { echo "$2" | sh; }; ', "alias mysql='sh -c'\n", "mysql() ( eval $2 ); ",
    ]) expect.soft(printed(`${own}mysql -p "a/;./x.sh"`)).toBe(`${own}mysql -p "a/;./x.sh"`);
  });
});

describe("a repository's address whose password holds a slash (row B)", () => {
  const forms = (command: string): string[] => [`${command} "${address(SLASH)}"`, `${command} '${address(SLASH)}' d`, `${command} ${address(SLASH)}`, `sh -c "${command.replaceAll('"', '\\"')} '${address(SLASH)}'"`];
  it.each(["-c a=b", "--config a=b", "--template d", "-u p", "-4", "-j8", "-qb main", "--server-option x", "--server-option=x", "--reject-shallow", "--ref-format files", "--bundle-uri u", "$OPTS", '--branch "$(cat b)"', "--branch $(cat b)"])("is hidden after git clone %s", (option) => {
    hiddenEverywhere(...forms(`git clone ${option}`));
  });
  it.each([
    'git -C "a b" clone', "git -c 'http.x=y' clone", "sudo -E git clone", "timeout 60 git clone", "env -i git clone", "npx cross-env A=b git clone", "if ! git clone", "A=$(x) git clone", "git.exe clone",
    "git remote add origin", "git remote set-url --push origin", "git submodule add -b main", "git fetch --depth 1", "git pull --rebase", "git push -u", "git push --force", "git ls-remote --tags", "npm install", "npm i -g", "yarn add -D", "pnpm add",
  ])("is hidden after %s", (command) => {
    hiddenEverywhere(...forms(command));
  });
  it("prints ports, references and packages as before", () => {
    for (const script of [
      'git clone "https://h.invalid:8443/a@b/r.git"', 'git clone "https://h.invalid:$PORT/a@b"', "npm i http://reg:4873/foo@1.2.3", 'curl "http://localhost:8080/@scope/pkg@h.co"', "curl https://h.co:8443/a@b.co",
      'curl "https://unpkg.com/react@18/x;y"', "docker run -p 8080:80 x", 'echo "see https://h.invalid/a: ask bob@b.co"', "printf 'username=ci\\npassword=%s\\n' \"$T\" | git credential approve",
    ]) expect.soft(printed(script)).toBe(script);
  });
});

describe("a value over a line break (row C)", () => {
  it.each([["a plain line break", "\n"], ["a backslash break and indentation", "\\\n  "]])("is hidden over %s", (_name, mark) => {
    const value = `${A}${mark}${Z}`;
    for (const command of ["sudo -E mysql", "timeout 5 mysql", "helm registry login -u b", "mongo"]) hiddenEverywhere(`${command} -p "${value}" x`, `${command} -p"${value}" x`, `${command} '-p${value}' x`);
    hiddenEverywhere(
      `eval "mysql -p '${value}'"`, `echo mysql -p "${value}"`, `ssh h "mysql -p '${value}'"`, `su -c "mysql -p '${value}'"`, `su x -c "tool --pwd '${value}'"`, `echo "mysql -p '${value}'" | sh`,
      `tool set --pwd "${value}"`, `mysql -h echo -p "${value}"`, `tool --pwd "${value}$(date)${Z}"`, `tool --pwd $'${value}'`, `tool "--pwd" "${value}"`, `tool() { x "$@"; }; tool --pwd "${value}"`,
    );
  });
  it("is hidden where a second shell takes what follows the break as one more argument, no command", () => {
    hiddenEverywhere(`eval mysql -p "${A}\\\n  ${Z}"`, `ssh h mysql -p "${A} ${Z}"`);
    expect(printed(`eval mysql -p "${A}\n./x.sh"`)).toBe(`eval mysql -p "${H}\n./x.sh"`);
  });
});

describe("a value behind text whose quote marks do not pair (row D)", () => {
  it.each([
    ["a here-document with an inch mark", 'cat <<E\n5" disk\nE\n'], ["a here-document with an apostrophe", "cat <<'E'\nit' x\nE\n"], ["a comment with both", "# it's 5\"\n"], ["an escaped mark", 'echo 5\\" ; '],
    ["an alias of another command and an assignment of a client's name", "alias ll='ls -l'; mysql=x node a && "], ["an assignment of a client's path", "mysql=/usr/bin/mysql; "],
  ])("is hidden behind %s", (_name, lead) => {
    hiddenEverywhere(`${lead}mysql -p "${SLASH}" x`, `${lead}mysql -p '${SLASH}' x`, `${lead}mysql -p "${A}\n${Z}" x`, `${lead}git clone '${address(SLASH)}'`);
  });
  it("is hidden behind a mark that nothing closes, which no shell runs", () => {
    hiddenEverywhere(`echo 5" ; mysql -p "${SLASH}"`, `git clone "https://bob:${A}$(${Z}@h.invalid/r.git"`);
  });
  it("is hidden with a backslash in it", () => {
    hiddenEverywhere(`mysql -p ab\\c/${Z}`, `mysql -p ${A}\\q/${Z}`, `mysql -p ${A}/x\\4${Z}`);
  });
});

describe("connection strings, arguments in quotes and every other key", () => {
  it.each(["\n", "\\\n", "/", " ", "/;", " /", ";"])("a connection string whose password holds %j (items 4 and 14)", (mark) => {
    const url = address(`${A}${mark}${Z}`, "postgres", "localhost/db");
    hiddenEverywhere(
      `psql "${url}" -c x`, `psql '${url}'`, `DATABASE_URL="${url}" node a.js`, `export DATABASE_URL='${url}'`, `sh -c "psql '${url}'; next"`, `OUT=$(psql "${url}")`, `OUT="$(psql "${url}")"`,
      `prisma migrate --url "${url}"`, `mongosh "${address(`${A}${mark}${Z}`, "mongodb+srv", "h/db")}"`,
    );
  });
  it.each(["/", " ", " /", ";"])("a connection string handed to a command that is not known, with %j", (mark) => {
    const url = address(`${A}${mark}${Z}`, "postgres", "localhost/db");
    hiddenEverywhere(`tool --url="${url}" x`, `tool "${url}" x`);
  });
  it("a bare connection string with a slash", () => {
    hiddenEverywhere(`psql ${address(SLASH, "postgres")}`, `DATABASE_URL=${address(SLASH, "postgres")} node a`, `sh -c "psql postgres://bob:${A} ${Z}@localhost/db"`);
  });
  it("an argument in quotes with its key (item 5)", () => {
    hiddenEverywhere(
      `tool "--password=${A} ${Z}" go`, `tool '--pwd=${A} ${Z}' go`, `sh -c "tool '--password=${A} ${Z}'"`, `env "API_KEY=${A} ${Z}" go`, `docker run -e "DB_PASSWORD=${A} ${Z}" img`, `env "MYSQL_PWD=${A} ${Z}" go`,
    );
  });
  it("a value with an escaped quoted part (item 6)", () => {
    hiddenEverywhere(`sh -c "tool password=${A}\\"b ${Z}\\"tail" go`, `sh -c "tool --password=ab\\"${A} b\\"${Z}" go`, `sh -c "mysql -p${A}\\"b ${Z}\\"tail" go`);
  });
  it.each([";", "]", "}", ",", ")"])("mysql's attached flag in quotes with %j in the value (item 15)", (mark) => {
    hiddenEverywhere(`mysql "-p${A}${mark}${Z}" db`, `mysql '-p${mark}${A}${Z}' db`, `sh -c "mysql '-p${A}${mark}${Z}' db"`);
  });
  it.each(["\n", " ", "\\\n"])("every other key, over %j (item 16)", (mark) => {
    const value = `${A}${mark}${Z}`;
    hiddenEverywhere(`curl "https://h.invalid/x?token=${value}" go`, `curl 'https://h.invalid/x?v=1&token=${value}' go`, `sh -c "curl https://h.invalid/x?token=\\"${value}\\" h"`);
    for (const key of ["password: ", "pwd: ", "MYSQL_PWD=", "DB_PASSWORD=", "db.passwd=", "tool --password=", "&& mysql -p", "tool --token "]) hiddenEverywhere(`x ${key}"${value}" go`, `sh -c "x ${key}'${value}' go"`, `${key.replace("&& ", "")}'${value}' go`);
  });
  it("a MYSQL_PWD value that starts with a slash (item 17)", () => {
    hiddenEverywhere(`MYSQL_PWD=/${A} mysql`, `export MYSQL_PWD=/${SLASH}`, `sh -c "MYSQL_PWD=/${A} mysql"`, `env MYSQL_PWD=/${A} mysql`, `docker run -e MYSQL_PWD=/${A} x`);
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
    for (const value of VALUES) hiddenEverywhere(`${"tool --token abcdefgh1; ".repeat(100)}${value}`, `${value}; ${"tool --token abcdefgh1; ".repeat(300)}`);
    hiddenEverywhere(`${VALUES[0]}; ${"echo aaaaaaa; ".repeat(1_300)}`, `${VALUES[0]}; echo ${"w ".repeat(2_100)}`);
    const block = ["-----BEGIN PRIVATE", " KEY-----\nabcd\n-----END PRIVATE", " KEY-----"].join("");
    for (const value of VALUES) hiddenEverywhere(`echo '${block}'; ${value} && echo '${block}'; ${value}`);
  });
  it.each([["a dollar bracket", "$(", ")"], ["backquotes", "`", "`"]])("hides them in %s that stands in double quotes (items 9 and 10)", (_name, open, close) => {
    for (const value of VALUES) hiddenEverywhere(`OUT="${open}${value}${close}"`, `sh -c "${open}${value.replaceAll('"', "'")}${close}"`, `eval "${open}${value.replaceAll('"', "'")}${close}"`, `echo ${open}${value}${close} | sh`);
  });
  it("hides one behind another statement's open call, and up to where the shell ends it (items 11 and 12)", () => {
    hiddenEverywhere(`crypt(a; ${VALUES[0]}`, `echo "crypt(a"; sh -c './a.sh --password "${A};${Z}"'`);
    expect(printed(`sh -c "tool --token ${A};)"`)).toBe(`sh -c "tool --token ${H};)"`);
    hiddenEverywhere(`tool "--password=${A})"`);
  });
  it.each(['echo "a\\.b"; ', 'echo "a\\\\b"; ', "a=(1 2); ", "echo $#; ", "echo a #b\n", 'echo "a"#b; ', "echo case esac alias; ", "echo '`'; ", "echo $\\\n(date); ", "for x in a b; do echo $x; done; ", "f() { date; }; ", "[[ a < b ]] && ", "cat <<-E > f\n\tx\n\tE\n", 'V="$(cat <<E\nit\'s\nE\n)"; '])("hides them behind %j (item 13)", (lead) => {
    for (const value of VALUES) hiddenEverywhere(`${lead}${value}`);
  });

  // The numbered shapes of GitLab #3895. Its items 2, 6, 7, 9 and 21 are printed on purpose, with their rows in
  // src/install-script-quoted-values.test.ts.
  it.each([
    ["1, a literal dollar sign", `mysql -p '$${A}'`], ["3, an argument in a quoted command", `sh -c "tool '--password=${A} ${Z}'"`],
    ["5, an address with a token alone", `git clone https://${SLASH}@h.invalid/r.git`], ["12, mysql's quoted argument in a quoted command", `sh -c "mysql '-p${A};${Z}' db"`],
    ["13, a slash and two blanks", `git clone "https://bob:${A}/a b;c d;;${Z}@h.invalid/r"`], ["13, a slash and a doubled operator", `sh -c "git clone 'https://bob:${A}/&&${Z}@h.invalid/r'"`],
    ...["port", "%NAME%", "{{name}}", "<name>", "XXXX"].map((name): [string, string] => [`14, a placeholder port ${name}`, `git clone "https://bob:${name}/${Z}@h.invalid/r"`]),
    ["15, a substitution's opening in single quotes", `mysql -p '${A}$(x)${Z}'`], ["15, a file's opening in single quotes", `tool --pwd '${A}<(x)${Z}'`], ["16, between two backquoted commands", `echo \`date\`; ${VALUES[0]}; echo \`date\``], ["16, a backquote in single quotes", `mysql -p '${A}\`${Z}'`],
    ["18, an escaped quoted part beside an address", `sh -c "curl https://h && tool password=${A}\\"c d\\"${Z}"`], ["19, a substitution whose output is run", `sh -c "x=$(${VALUES[0]})"`], ["20, beside a comment in a substitution", `x=$(${VALUES[0]} # c\n)`],
    ["20, behind a backquote with no pair", `echo \`; ${VALUES[0]}`], ["23, a query value with a blank", `tool "https://h.invalid/x?token=${A} ${Z}"`], ["24, behind an npx command", `npx a "b" && psql "${address(`${A} ${Z}`, "postgres")}" && git clone "${address(`${A}/;${Z}`)}"`],
    ["a written line break in a quoted value of a capture (GitLab #4004)", `V=$(mysql -p"${A}\\\n  ${Z}" db)`], ["the same in quotes (GitLab #4004)", `V="$(mysql -p"${A}\\\n  ${Z}" db)"`],
  ])("hides item %s", (_name, script) => {
    hiddenEverywhere(script);
  });

  // Scripts of several commands, in every order of their constructs. Where the redactor hides a part and the row prints it, the shell
  // ended the value in front of it: it stands behind an operator or a break that no quote mark covers.
  it("ends no value earlier than the redactor does, in generated scripts", () => {
    const leads = ["", "# it's\n", "cat <<E\n5\" x\nE\n", "x=$((1+2)); ", "case a in a) true;; esac; ", "sudo -E ", "timeout 5 ", "A=$(date) "];
    const shells: ((command: string) => string)[] = [
      (c) => c, (c) => `(${c})`, (c) => `V=$(${c})`, (c) => `V="$(${c})"`, (c) => `sh -c "${c.replace(/["\\$`]/g, "\\$&")}"`, (c) => `eval "${c.replace(/["\\$`]/g, "\\$&")}"`, (c) => `echo '${c.replaceAll("'", `'\\''`)}' | sh`, (c) => `sh <<'E'\n${c}\nE\n`,
    ];
    const marks = [";", "|", "&", "(", ")", "]", "<", " ", "\n", "/;", "#", "'", "`x`", "$(x)"];
    const keys: ((value: string) => string)[] = [
      (v) => `mysql -p"${v}" db`, (v) => `mysql -p "${v}" db`, (v) => `tool "--password=${v}" x`, (v) => `psql "${address(v, "postgres")}"`, (v) => `git clone "${address(v)}" d`, (v) => `curl -u "bob:${v}" h`, (v) => `curl -H "X-Api-Key: ${v}" h`, (v) => `curl "https://h.invalid/x?token=${v}"`, (v) => `DB_PASSWORD="${v}" x`,
    ];
    const leaks: string[] = [];
    let judged = 0;
    for (const [i, lead] of leads.entries()) for (const [j, shell] of shells.entries()) for (const [k, mark] of marks.entries()) for (const [n, key] of keys.entries()) {
      const other = keys[(i + j + k + n) % keys.length]!(`${A}${marks[(k + n) % marks.length]!}${Z}`);
      const script = n % 2 === 0 ? `${lead}${shell(key(`${A}${mark}${Z}`))}; ./next.sh; ${other}` : `${other}; ./next.sh; ${lead}${shell(key(`${A}${mark}${Z}`))}`;
      judged++;
      const shown = printed(script);
      if (shown.includes(A) || shown.includes(Z)) leaks.push(script);
      // Behind a mark with no pair the row's older rules hide to the end of the script.
      if (mark !== "'" && lead !== leads[1] && lead !== leads[2]) expect.soft(shown, script).toContain("; ./next.sh; ");
    }
    expect(leaks).toEqual([]);
    expect(judged).toBe(8 * 8 * 14 * 9);
  });
});

// GitLab#4073 criterion 5: the program of each script is one a shell runs, and the row names it.
it.each([
  "sh -c \"mysql -p a/;./x.sh\"", "eval \"tool --pwd a;./x.sh\"", "echo 'mysql -p a/\\n./x.sh' | sh", "{ echo \"mysql -p 'a'/;./x.sh\"; } | sh", "f() { echo 'tool --pwd a;./x.sh'; }; f | sh", "echo 'tool --pwd a;./x.sh' > f; . ./f",
  "mysql -p \"a/$(./x.sh)\"", "sh -c \"git clone 'https://bob:a$(./x.sh)b@h.invalid/r.git'\"", "cat <<E | sh\nmysql -p 'a/`./x.sh`'\nE\n", "V=`tool --pwd \\\"a ; ./x.sh b\\\"`", "ssh h mysql -p 'a/;./x.sh'", "docker exec mysql sh -p ./x.sh",
  "tar xf a --to-command=\"http://a:b/;./x.sh;z@h.co\"", "runall \"http://a:b/;./x.sh;z@h.co\"", "tmux new mysql -p \"a/;./x.sh\"", "git clone https://bob:a;./x.sh", "cat <<E | sh\nmysql -p \"a/\\$(./x.sh)\"\nE\n",
])("prints the program that %j runs", (script) => {
  expect(printed(script)).toContain("./x.sh");
});

// Review round 1 of PR 545. A program that main's row prints is printed, whatever stands where a client's name or a password can.
describe("a program that the script runs is printed", () => {
  const RUN = "./x.sh";
  it.each([
    // 545-R1-1: a client's name that is an option's value, a user, a package or a container.
    `npm exec --package mongo -- node -p "require('./x.sh')"`, `npm exec -p mongo node -p ${RUN}`, `npm exec --foo mongo -- node -p ${RUN}`, `pnpm --filter mongo exec node -p ${RUN}`, `yarn dlx -p mongo node -p ${RUN}`,
    `kubectl run mongo --image mongo -- node -p "require('./x.sh')"`, `kubectl exec mongo -c mongo -- node -p ${RUN}`, `buildah run login -- sh -p ${RUN}`, `docker run -uroot mongo sh -p ${RUN}`,
    `sudo -Hu mysql bash -p ${RUN}`, `sudo -Hu mysql mkdir -p ${RUN}`, `env -vu mysql sh -p ${RUN}`, `flock -xw 5 mysql sh -p ${RUN}`, `exec -ca mysql bash -p ${RUN}`, `runuser -u mysql -- bash -p ${RUN}`, `strace -u mysql bash -p ${RUN}`,
    `foo -u mysql -p ${RUN}`, `foo mongo node -p ${RUN}`, `foo mongo -p ${RUN}`, `find . -exec bash -p ${RUN} \\;`,
    // 545-R1-2: a text that reaches a shell through a function's output or a variable.
    `f() { echo mysql -p "a/;${RUN};"; }; eval "$(f)"`, `f() { echo mysql -p "a/;${RUN};"; }; V=\`f\`; eval "$V"`, `f() { echo git clone "https://a:b/;${RUN};c@h.co/r"; }; eval "$(f)"`, `f() { echo psql "postgres://a:b/;${RUN};c@h.co/r"; }; eval "$(f)"`,
    `git() { echo "$2"; }; git clone "https://a:b/;${RUN};c@h.co/r" | sh`, `git() { U="$2"; }; git clone "https://a:b/;${RUN};c@h.co/r"; eval "$U"`, `git() { cat <<E | sh\n$2\nE\n}; git clone "https://a:b/;${RUN};c@h.co/r"`,
    `U="postgres://a:b/;${RUN};c@h.co/d"; eval "echo $U"`, `U="postgres://a:b/;${RUN};c@h.co/d"; sh -c "echo $U"`, `X_PWD=${RUN}; $X_PWD`, `X_PWD=${RUN}; sudo $X_PWD`, `export X_PWD=${RUN}; sh -c "$X_PWD"`,
    // 545-R1-3: a function whose body is another compound command.
    ...["if true; then sh -c \"$2\"; fi", "for a in 1; do sh -c \"$2\"; done", "while true; do sh -c \"$2\"; break; done", "case a in a) sh -c \"$2\";; esac"].flatMap((body) => [`mysql() ${body}; mysql -p "a/;${RUN}"`, `function mysql ${body}; mysql -p "a/;${RUN}"`]),
    `git() if true; then sh -c "$2"; fi; git clone "https://a:b/;${RUN};c@h.co/r"`,
    // 545-R1-4: a value with an operator, handed to a command that may run it.
    `./runall "--password=a ;${RUN}"`, `./runall "https://h.co/x?token=a ;${RUN}"`, `./runall "postgres://a:b/;${RUN};c@h.co/d"`, `./runall --url="postgres://a:b/;${RUN};c@h.co/d"`, `./runall "postgres://a:b\n${RUN}\nc@h.co/d"`,
    // Names given to a shell by way of a variable or another function, and the shell's own `$1`.
    `MYSQL="sh -c"; mysql() { $MYSQL "$@"; }; mysql -p "a/;${RUN}"`, `run() { "$@"; }; mysql() { run sh "$@"; }; mysql -p ${RUN}`, `mysql() { docker exec c sh "$@"; }; mysql -p ${RUN}`, `sh -c 'eval "$1"' _ "http://a:b/;${RUN};c@h.co"`,
    `mysql -p $'a\\';${RUN};'b'`,
  ])("%j", (script) => {
    expect(printed(script)).toContain("x.sh");
  });
});

describe("a client is found behind what starts it, and its value hidden (review round 1 of PR 545)", () => {
  const OPERATOR = `${A}/;${Z}`;
  it.each([
    `sudo -Hu root mongo h -u b -p ${SLASH}`, `runuser -u x -- mongo h -u b -p "${OPERATOR}"`, `setpriv --reuid x helm registry login h -u b -p "${OPERATOR}"`, `systemd-run --wait mongo h -u b -p "${OPERATOR}"`, `dockerize -wait tcp://db mongo h -u b -p "${OPERATOR}"`,
    `retry 3 helm registry login h -u b -p ${SLASH}`, `retry mongo h -u b -p ${SLASH}`, `$SUDO mongo h -u b -p ${SLASH}`, `find . -exec mysql -p "${OPERATOR}" \\;`, `npm exec -- mongo -p "${OPERATOR}"`, `docker run -itu root img mysql -p "${OPERATOR}"`, `kubectl run x --image mysql -- mysql -p "${OPERATOR}"`,
    // 545-S1-3: argument wrappers, a second argument of a shell, dollar quotes that two shells end at different places.
    ...["tini -s --", "dumb-init", "strace -o f", "wait-for-it db:1 -t 3 --", "dotenvx run -f a --"].map((wrapper) => `${wrapper} mysql -p "${OPERATOR}"`),
    `sh -c "git -C "a b" clone '${address(SLASH)}'"`, `mysql -p $'${A}\\'${Z}/'`, `psql $'postgres://bob:${A}\\'${Z}@h.co/d'`,
    // 545-S1-3: functions that only hand their arguments on.
    `mysql() { docker exec db mysql "$@"; }; mysql -p "${OPERATOR}"`, `psql() { docker exec db psql "$@"; }; psql "${address(OPERATOR, "postgres")}"`, `MYSQL=/usr/bin/mysql; mysql() { $MYSQL "$@"; }; mysql -p "${OPERATOR}"`, `MYSQL="docker exec db mysql"; mysql() { $MYSQL "$@"; }; mysql -p "${OPERATOR}"`,
    `my() { command mysql "$@"; }; mysql() { my "$@"; }; mysql -p "${OPERATOR}"`, `log() { echo "$@"; }; mysql() { log start; command mysql "$@"; }; mysql -p "${OPERATOR}"`, `mysql() { return 0; }; mysql -p "${OPERATOR}"`,
    `MYSQL_PWD=/${A} mysql`, `export MYSQL_PWD=/${A}; mysql db`,
  ])("%j", (script) => {
    hiddenEverywhere(script);
  });
  // 545-S1-2: an option letter that takes no value, or one that is no command, in front of an address.
  it.each(["psql -X", "psql -x", "psql -e", "psql -E", "pg_dump -c", "pg_dump -C", "pg_restore -x", "redis-cli -x"])("a connection string right behind %j", (command) => {
    hiddenEverywhere(`${command} "${address(SLASH, "postgres")}"`, `${command} "${address(`${A}/;${Z}`, "postgres")}"`);
  });
  it.each(["wget -c", "wget -x", "npm i -E", "pnpm add -E", "yarn add -E", "curl -x"])("an address right behind %j", (command) => {
    hiddenEverywhere(`${command} "${address(SLASH)}"`);
  });
});

describe("the reader's bounds", () => {
  it("leaves the rest of a script nested past the bound to the other rules, and reads up to it", () => {
    hiddenEverywhere(`${"(".repeat(20)}mysql -p "${SLASH}"${")".repeat(20)}`);
    expect(installScriptValues(`mysql -p "${SLASH}"; ${"(".repeat(40)}mysql -p "${SLASH}"${")".repeat(40)}`)).toHaveLength(1);
    expect(installScriptValues(`${"sudo ".repeat(20)}mysql -p "${SLASH}"`)).toHaveLength(1);
    expect(installScriptValues(`${"sudo ".repeat(40)}mysql -p "${SLASH}"`)).toEqual([]);
  });
  it("reads a command that nothing closes again at most eight times", () => {
    const value = `; mysql -p "${SLASH}" x`;
    expect(installScriptValues(`echo ${"$(".repeat(3)}${value}`).length).toBeGreaterThan(0);
    expect(installScriptValues(`echo ${"$(".repeat(20)}${value}`)).toEqual([]);
  });
  // Second readings must not multiply with nesting (545-S1-1): here-documents inside each other, each opened behind openings that
  // nothing closes. Before the shared budget each level cost nine times the one before.
  it.each([["$(", 4], ["$(", 1], ["`", 1], ['"$(', 2]] as const)("reads here-documents nested behind %j, %i times, in bounded work", (opening, times) => {
    const nested = (levels: number, length: number): string => {
      let text = `mysql -p "a/b" ${"x ".repeat(length)}`;
      for (let level = 0; level < levels; level++) text = `${opening.repeat(times)}cat <<'E${level}'\n${text}\nE${level}\n`;
      return text;
    };
    for (const levels of [1, 2, 3, 4, 5]) {
      const script = nested(levels, 2_000);
      expect.soft(pushes(script) / script.length, `${levels} levels`).toBeLessThan(260);
    }
  });
  // The work is counted, not timed: every character read into a word is pushed onto the word's lists.
  const pushes = (text: string): number => {
    const push = Array.prototype.push;
    let pushed = 0;
    Array.prototype.push = function (this: unknown[], ...items: unknown[]): number {
      pushed += items.length;
      return push.apply(this, items);
    };
    try {
      installScriptValues(text);
    } finally {
      Array.prototype.push = push;
    }
    return pushed;
  };
  it.each(["$(", "`", '"', "'", "(", "{ ", "${", 'sh -c "', 'eval "', "echo ", "sudo ", "ownwrapper mysql ", "<<E\n", "$((", "concurrently ", "eval eval x ", "alias a=b ", 'tool --pwd "a', "git clone https://a:b ", 'f() { x "$@"; }; f -p a/b; '])("reads %j repeated in linear work", (piece) => {
    // An odd and an even number of pieces: a last quote mark that pairs and one that does not are read differently.
    const pieces = (length: number): number => 2 * Math.floor(length / piece.length / 2);
    const cost = (length: number): number => pushes(piece.repeat(pieces(length))) + pushes(piece.repeat(pieces(length) + 1));
    expect(cost(16_000) / Math.max(cost(8_000), 1_000)).toBeLessThan(2.5);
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
