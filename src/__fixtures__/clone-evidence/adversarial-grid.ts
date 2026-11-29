// GitLab #2330, 383-S3-1: a generated grid of credential-named values for src/clone-evidence.test.ts. Each case is one
// code fragment holding a made-up value tied to a credential name, followed by an ordinary neighbouring statement:
// names (six per language, in its case style) x value shapes (one literal, concatenation over lines, a wrapped call
// default, `||` / `??` / ternary / elvis defaults, templates and interpolation, triple-quoted, raw and verbatim strings,
// a number) x layouts (same line, value on the next line, keyless start, property, argument, function or getter body,
// class member, comment) x ten formats of six language families.
export interface GridCase { id: string; format: string; fragment: string; value: string; neighbourKept: boolean }

const camel = ["signingKey", "apiToken", "clientSecret", "dbPassword", "privateKey", "authHeader"];
const snake = ["signing_key", "api_token", "client_secret", "db_password", "private_key", "auth_header"];
const kebab = ["signing-key", "api-token", "client-secret", "db-password", "private-key", "auth-header"];
const pascal = ["SigningKey", "ApiToken", "ClientSecret", "DbPassword", "PrivateKey", "AuthHeader"];

interface Lang {
  format: string;
  names: string[];
  /** Value expressions: each holds the made-up value V once, some over several lines. */
  shapes: Record<string, (v: string) => string>;
  variable: (name: string, expr: string) => string;
  /** The same declaration with the line broken after its assignment. */
  wrapped: (name: string, expr: string) => string;
  /** What is left of `variable` when the name differs between the two files. */
  keyless: (expr: string) => string;
  property: (name: string, expr: string) => string;
  argument: (name: string, expr: string) => string;
  body: (name: string, expr: string) => string;
  field: (name: string, expr: string) => string;
  comments: (name: string, v: string) => string[];
  neighbour: string;
  /** False where statements have no terminator this model reads, so the neighbour may be hidden with the value. */
  neighbourKept: boolean;
  number: string;
}

const N = `"neighbour_7"`;
const cLike = (over: Partial<Lang> & Pick<Lang, "format" | "names" | "shapes" | "variable" | "wrapped" | "keyless" | "property" | "argument" | "body" | "field">): Lang => ({
  comments: (name, v) => [`// ${name}: ${v}`, `/* ${name} = ${v} */`, `// the ${name.replace(/[_-]|(?<=[a-z])(?=[A-Z])/g, " ").toLowerCase()} is ${v}`],
  neighbour: `compute(7, ${N});`, neighbourKept: true, number: "4821973", ...over,
});

const LANGS: Lang[] = [
  ...["typescript", "tsx"].map((format) => cLike({
    format, names: camel,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-" +\n  "${v}" +\n  "-post"`,
      concatLeading: (v) => `"pre-"\n  + "${v}"\n  + "-post"`,
      wrappedCall: (v) => `env("STAGE_VALUE",\n  "${v}")`,
      orDefault: (v) => `process.env.STAGE_VALUE\n  || "${v}"`,
      nullish: (v) => `load(stage) ??\n  "${v}"`,
      ternary: (v) => `isProd ? load()\n  : "${v}"`,
      template: (v) => `\`v-\${stage}-${v}\``,
      templateLines: (v) => `\`\n${v}\n\``,
      single_quoted: (v) => `'${v}'`,
    },
    variable: (name, expr) => `export const ${name} = ${expr};`,
    wrapped: (name, expr) => `export const ${name} =\n  ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `const settings = {\n  region: stage,\n  ${name}:\n    ${expr},\n};`,
    argument: (name, expr) => `function connect(host: string, ${name} = ${expr}) {\n  return host;\n}`,
    body: (name, expr) => `export function get${name[0]!.toUpperCase()}${name.slice(1)}(): string {\n  const stage = load();\n  return ${expr};\n}`,
    field: (name, expr) => `class Settings {\n  private readonly ${name}: string\n    = ${expr};\n}`,
  })),
  {
    format: "python", names: snake,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `("pre-"\n    "${v}"\n    "-post")`,
      backslash: (v) => `"pre-" + \\\n    "${v}"`,
      wrappedCall: (v) => `os.environ.get("STAGE_VALUE",\n                 "${v}")`,
      orDefault: (v) => `os.getenv("STAGE_VALUE") or "${v}"`,
      ternary: (v) => `load() if is_prod else "${v}"`,
      fstring: (v) => `f"v-{stage}-${v}"`,
      triple: (v) => `"""\n${v}\n"""`,
      rawBytes: (v) => `rb'${v}'`,
    },
    variable: (name, expr) => `${name.toUpperCase()} = ${expr}`,
    wrapped: (name, expr) => `${name.toUpperCase()} = \\\n    ${expr}`,
    keyless: (expr) => `= ${expr}`,
    property: (name, expr) => `SETTINGS = {\n    "region": stage,\n    "${name}":\n        ${expr},\n}`,
    argument: (name, expr) => `def connect(host, ${name}=${expr}):\n    return host`,
    body: (name, expr) => `def get_${name}():\n    stage = load()\n    return ${expr}`,
    field: (name, expr) => `class ${name.split("_").map((w) => w[0]!.toUpperCase() + w.slice(1)).join("")}:\n    stage = load()\n    value = ${expr}`,
    comments: (name, v) => [`# ${name}: ${v}`, `# the ${name.replace(/_/g, " ")} is ${v}`],
    neighbour: `compute(7, ${N})`, neighbourKept: true, number: "4821973",
  },
  cLike({
    format: "go", names: camel,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-" +\n\t"${v}" +\n\t"-post"`,
      wrappedCall: (v) => `getenv("STAGE_VALUE",\n\t"${v}")`,
      raw: (v) => `\`\n${v}\n\``,
    },
    variable: (name, expr) => `var ${name} = ${expr}`,
    wrapped: (name, expr) => `var ${name} =\n\t${expr}`,
    keyless: (expr) => `= ${expr}`,
    property: (name, expr) => `settings := Settings{\n\tRegion: stage,\n\t${name[0]!.toUpperCase()}${name.slice(1)}: ${expr},\n}`,
    argument: (name, expr) => `client.Configure(${name},\n\t${expr})`,
    body: (name, expr) => `func ${name}() string {\n\tstage := load()\n\treturn ${expr}\n}`,
    field: (name, expr) => `const (\n\tstageName = "s"\n\t${name} string = ${expr}\n)`,
    neighbour: `compute(7, ${N})`,
  }),
  cLike({
    format: "java", names: camel,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-" +\n    "${v}" +\n    "-post"`,
      wrappedCall: (v) => `env.getOrDefault("STAGE_VALUE",\n    "${v}")`,
      ternary: (v) => `isProd ? load()\n    : "${v}"`,
      textBlock: (v) => `"""\n    ${v}\n    """`,
    },
    variable: (name, expr) => `private static final String ${name} = ${expr};`,
    wrapped: (name, expr) => `private static final String ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `settings.put("${name}",\n    ${expr});`,
    argument: (name, expr) => `client.configure(${name}, ${expr});`,
    body: (name, expr) => `public String get${name[0]!.toUpperCase()}${name.slice(1)}() {\n  String stage = load();\n  return ${expr};\n}`,
    field: (name, expr) => `class ${name[0]!.toUpperCase()}${name.slice(1)}Holder {\n  static final String VALUE = ${expr};\n}`,
  }),
  cLike({
    format: "kotlin", names: camel,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-" +\n    "${v}" +\n    "-post"`,
      wrappedCall: (v) => `env("STAGE_VALUE",\n    "${v}")`,
      elvis: (v) => `env("STAGE_VALUE")\n    ?: "${v}"`,
      template: (v) => `"v-\${stage["k"]}-${v}"`,
      raw: (v) => `"""\n${v}\n"""`,
    },
    variable: (name, expr) => `val ${name} = ${expr}`,
    wrapped: (name, expr) => `val ${name} =\n    ${expr}`,
    keyless: (expr) => `= ${expr}`,
    property: (name, expr) => `val settings = mapOf(\n    "region" to stage,\n    "${name}" to\n        ${expr},\n)`,
    argument: (name, expr) => `fun connect(host: String, ${name}: String = ${expr}) {\n    open(host)\n}`,
    body: (name, expr) => `val ${name}: String\n    get() {\n        val stage = load()\n        return ${expr}\n    }`,
    field: (name, expr) => `object ${name[0]!.toUpperCase()}${name.slice(1)} {\n    const val VALUE = ${expr}\n}`,
    neighbour: `compute(7, ${N})`, neighbourKept: false,
  }),
  cLike({
    format: "csharp", names: pascal,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-" +\n    "${v}" +\n    "-post"`,
      wrappedCall: (v) => `Env.Get("STAGE_VALUE",\n    "${v}")`,
      nullish: (v) => `Env.Get("STAGE_VALUE")\n    ?? "${v}"`,
      interpolated: (v) => `$"v-{stage["k"]}-${v}"`,
      verbatim: (v) => `@"\n${v}\n"`,
      raw: (v) => `"""\n    ${v}\n    """`,
    },
    variable: (name, expr) => `private const string ${name} = ${expr};`,
    wrapped: (name, expr) => `private const string ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `var settings = new Settings\n{\n    Region = stage,\n    ${name} =\n        ${expr},\n};`,
    argument: (name, expr) => `void Connect(string host, string ${name} = ${expr})\n{\n    Open(host);\n}`,
    body: (name, expr) => `public string ${name}\n{\n    get\n    {\n        var stage = Load();\n        return ${expr};\n    }\n}`,
    field: (name, expr) => `var map = new Dictionary<string, string>\n{\n    { "${name}", ${expr} },\n};`,
  }),
  cLike({
    format: "rust", names: snake,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `concat!("pre-",\n    "${v}")`,
      wrappedCall: (v) => `env_or("STAGE_VALUE",\n    "${v}")`,
      unwrapOr: (v) => `std::env::var("STAGE_VALUE")\n    .unwrap_or("${v}".into())`,
      raw: (v) => `r#"\n"${v}"\n"#`,
      bytes: (v) => `b"${v}"`,
    },
    variable: (name, expr) => `const ${name.toUpperCase()}: &str = ${expr};`,
    wrapped: (name, expr) => `const ${name.toUpperCase()}: &str =\n    ${expr};`,
    keyless: (expr) => `: &str = ${expr};`,
    property: (name, expr) => `let settings = Settings {\n    region: stage,\n    ${name}:\n        ${expr},\n};`,
    argument: (name, expr) => `client.configure(${name},\n    ${expr});`,
    body: (name, expr) => `fn ${name}<'a>() -> &'a str {\n    let stage = load();\n    ${expr}\n}`,
    field: (name, expr) => `impl ${name.split("_").map((w) => w[0]!.toUpperCase() + w.slice(1)).join("")} {\n    const VALUE: &'static str = ${expr};\n}`,
  }),
  {
    format: "clojure", names: kebab,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `(str "pre-"\n       "${v}"\n       "-post")`,
      orDefault: (v) => `(or (env "STAGE_VALUE")\n      "${v}")`,
      lines: (v) => `"\n${v}\n"`,
    },
    variable: (name, expr) => `(def ${name} ${expr})`,
    wrapped: (name, expr) => `(def ${name}\n  ${expr})`,
    keyless: (expr) => `${expr})`,
    property: (name, expr) => `(def settings\n  {:region stage\n   :${name}\n   ${expr}})`,
    argument: (name, expr) => `(configure client ${name}\n  ${expr})`,
    body: (name, expr) => `(defn get-${name} []\n  (let [stage (load-stage)]\n    ${expr}))`,
    field: (name, expr) => `(defrecord ${name} [value])\n(def default-${name}\n  (->${name} ${expr}))`,
    comments: (name, v) => [`; ${name} ${v}`, `;; the ${name.replace(/-/g, " ")} is ${v}`],
    neighbour: `(compute 7 ${N})`, neighbourKept: true, number: "4821973",
  },
  cLike({
    format: "cpp", names: snake,
    shapes: {
      single: (v) => `"${v}"`,
      concat: (v) => `"pre-"\n    "${v}"\n    "-post"`,
      wrappedCall: (v) => `env_or("STAGE_VALUE",\n    "${v}")`,
      ternary: (v) => `is_prod ? load()\n    : "${v}"`,
      raw: (v) => `R"key(\n"${v}"\n)key"`,
    },
    variable: (name, expr) => `static const char* ${name} = ${expr};`,
    wrapped: (name, expr) => `static const char* ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `settings["${name}"] =\n    ${expr};`,
    argument: (name, expr) => `void connect(std::string host, std::string ${name} = ${expr}) {\n    open(host);\n}`,
    body: (name, expr) => `const char* get_${name}() {\n    auto stage = load();\n    return ${expr};\n}`,
    field: (name, expr) => `#define ${name.toUpperCase()} ${expr.replace(/\n/g, " \\\n")}`,
  }),
];

/** Every case of the grid: names x value shapes x layouts, per language. Each value is made up and unique to its case. */
export function gridCases(): GridCase[] {
  const cases: GridCase[] = [];
  let serial = 0;
  for (const lang of LANGS) {
    const add = (label: string, body: string, value: string, neighbourKept = lang.neighbourKept): void => {
      cases.push({ id: `${lang.format}/${label}`, format: lang.format, fragment: `${body}\n${lang.neighbour}`, value, neighbourKept });
    };
    for (const name of lang.names) {
      const shapes: Array<[string, (v: string) => string]> = [...Object.entries(lang.shapes), ["number", () => lang.number]];
      for (const [shape, make] of shapes) {
        const value = shape === "number" ? lang.number : `Zq${(serial++).toString(36)}x7Lm2Pv9`;
        const expr = make(value);
        add(`${name}/${shape}/same-line`, lang.variable(name, expr), value);
        add(`${name}/${shape}/next-line`, lang.wrapped(name, expr), value);
        add(`${name}/${shape}/keyless`, lang.keyless(expr), value);
        add(`${name}/${shape}/property`, lang.property(name, expr), value);
        add(`${name}/${shape}/argument`, lang.argument(name, expr), value);
        add(`${name}/${shape}/body`, lang.body(name, expr), value);
        add(`${name}/${shape}/field`, lang.field(name, expr), value);
      }
      const spoken = `Zq${(serial++).toString(36)}c4Tn8Rw1`;
      // A comment that names a credential leads the neighbour statement, which is hidden with it.
      for (const [index, comment] of lang.comments(name, spoken).entries()) add(`${name}/comment-${index}`, comment, spoken, false);
    }
  }
  return cases;
}
