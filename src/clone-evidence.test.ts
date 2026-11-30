import { describe, expect, it } from "vitest";
import { cloneEvidence, quoteCodeClone, readCodeClone } from "./clone-evidence.js";
import { jscpdToFindings } from "./quality-scan.js";

// GitLab #2330, the quoted text of an M4 code clone (383-S3-1, 383-R4-1). Every row goes through jscpdToFindings, the
// function both CLIs build the finding with; src/quality-scan.test.ts runs a sample of the same shapes through real
// jscpd. Every value is made up.
const WITHHELD = /^The cloned text is not quoted/;
const NOTE_NAMED = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential.)";
const NOTE_HEADLESS = "(Hidden as [REDACTED] in this quote: each string, number and comment in the statement the copy opens partway through, whose name is outside the copied text.)";
const NOTE_BOTH = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential; and each string, number and comment in the statement the copy opens partway through, whose name is outside the copied text.)";

/** The evidence a finding carries for one clone, through jscpdToFindings as both CLIs build it. */
function findingOf(format: string, fragment: string): string {
  const [finding] = jscpdToFindings({
    statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } },
    duplicates: [{ format, lines: 12, tokens: 90, fragment, firstFile: { name: "a.x", start: 1, end: 12 }, secondFile: { name: "b.x", start: 1, end: 12 } }],
  });
  return finding!.evidence;
}

// GitLab #2330, ruling 5: a finding no longer quotes the JavaScript family (javascript, jsx, tsx, typescript), and the
// rule that reads those formats is kept for GitLab #2400. The rows below that name one of them therefore read what the
// RULE answers (readCodeClone, composed into evidence by cloneEvidence exactly as a finding composes it), not what a
// finding shows; the tests on findingOf say what a finding shows. Every other format goes through the finding.
const KEPT_FOR_2400 = new Set(["javascript", "jsx", "tsx", "typescript"]);
function evidenceOf(format: string, fragment: string): string {
  if (!KEPT_FOR_2400.has(format)) return findingOf(format, fragment);
  const dup = { format, lines: 12, tokens: 90, firstFile: { name: "a.x" }, secondFile: { name: "b.x" } };
  return cloneEvidence(dup, readCodeClone(fragment, format), 240);
}

const V = "q7Zx9LmP2vR8tY4wK6nB3cD5fG1hJ0sA";
const HEX = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const PEM = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun";

// GitLab #2330, 383-R4-1: clone fragments of the kind an application's sign-in code produces, none holding a secret.
// The (e) test below measures how many keep a quoted preview, so a rule that withholds the text of ordinary
// auth-flow code fails there. Fragments start where jscpd starts a clone: at a statement, a tag, or partway through one.
const AUTH_FLOW_CORPUS: ReadonlyArray<readonly [format: string, fragment: string]> = [
  // Next.js App Router pages and client components.
  ["tsx", `"use client";\n\nimport { useState } from "react";\nimport { useRouter } from "next/navigation";\n\nexport default function LoginPage() {\n  const router = useRouter();\n  const [email, setEmail] = useState("");\n  const [error, setError] = useState<string | null>(null);`],
  ["tsx", `"use client";\n\nimport { signIn } from "next-auth/react";\nimport { Button } from "@/components/ui/button";\n\nexport function SignInButton() {\n  return <Button onClick={() => signIn("github")}>Sign in</Button>;\n}`],
  ["tsx", `'use client'\n\nimport { useSession } from 'next-auth/react'\n\nexport function UserMenu() {\n  const { data: session, status } = useSession()\n  if (status === 'loading') return null\n  return <span>{session?.user?.name}</span>\n}`],
  ["tsx", `const { user } = useAuth();\nconst router = useRouter();\n\nuseEffect(() => {\n  if (!user) router.replace("/login");\n}, [user, router]);`],
  ["tsx", `<AuthProvider>\n  <ThemeProvider attribute="class" defaultTheme="system">\n    <Header />\n    <main className="container mx-auto">{children}</main>\n  </ThemeProvider>\n</AuthProvider>`],
  ["tsx", `if (!token) return null;\n\nreturn (\n  <div className="flex items-center gap-2">\n    <Avatar src={user.image} />\n    <span>{user.name}</span>\n  </div>\n);`],
  ["tsx", `const session = await auth();\nif (!session?.user) redirect("/login");\n\nconst projects = await db.project.findMany({ where: { ownerId: session.user.id } });`],
  ["tsx", `export default async function DashboardPage() {\n  const session = await getServerSession(authOptions);\n  if (!session) {\n    redirect("/api/auth/signin");\n  }\n  return <Dashboard user={session.user} />;\n}`],
  ["tsx", `<form onSubmit={handleSubmit} className="space-y-4">\n  <Label htmlFor="email">Email</Label>\n  <Input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />\n  <Label htmlFor="password">Password</Label>\n  <Input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />\n  <Button type="submit" disabled={loading}>Sign in</Button>\n</form>`],
  ["tsx", `async function handleSubmit(event: React.FormEvent) {\n  event.preventDefault();\n  setLoading(true);\n  const result = await signIn("credentials", { email, password, redirect: false });\n  if (result?.error) setError("Invalid email or password");\n  else router.push("/dashboard");\n}`],
  ["tsx", `<p className="text-sm text-muted-foreground">\n  Don&apos;t have an account?{" "}\n  <Link href="/register" className="underline">\n    Sign up\n  </Link>\n</p>`],
  ["tsx", `export function PasswordResetForm({ token }: { token: string }) {\n  const [password, setPassword] = useState("");\n  const [confirm, setConfirm] = useState("");\n  const mismatch = password !== confirm;`],
  ["tsx", `className="rounded-md border px-3 py-2"\n  placeholder="you@example.com"\n  required\n/>\n{error && <p className="text-red-600">{error}</p>}`],
  ["tsx", `{session ? (\n  <Button variant="ghost" onClick={() => signOut()}>\n    Sign out\n  </Button>\n) : (\n  <Button onClick={() => signIn()}>Sign in</Button>\n)}`],
  // NextAuth configuration and route handlers.
  ["typescript", `export const authOptions: NextAuthOptions = {\n  adapter: PrismaAdapter(prisma),\n  session: { strategy: "jwt" },\n  pages: { signIn: "/login" },\n  providers: [\n    GitHubProvider({\n      clientId: env.GITHUB_ID,\n      clientSecret: env.GITHUB_SECRET,\n    }),\n  ],`],
  ["typescript", `callbacks: {\n    async jwt({ token, user }) {\n      if (user) token.id = user.id;\n      return token;\n    },\n    async session({ session, token }) {\n      if (session.user) session.user.id = token.id as string;\n      return session;\n    },\n  },`],
  ["typescript", `const handler = NextAuth(authOptions);\n\nexport { handler as GET, handler as POST };`],
  ["typescript", `CredentialsProvider({\n  name: "Credentials",\n  credentials: {\n    email: { label: "Email", type: "email" },\n    password: { label: "Password", type: "password" },\n  },\n  async authorize(credentials) {\n    if (!credentials?.email || !credentials.password) return null;`],
  ["typescript", `const user = await prisma.user.findUnique({ where: { email: credentials.email } });\nif (!user || !user.passwordHash) return null;\nconst valid = await bcrypt.compare(credentials.password, user.passwordHash);\nif (!valid) return null;\nreturn { id: user.id, email: user.email, name: user.name };`],
  ["typescript", `return verifyPassword(input, hash);`],
  ["typescript", `export async function POST(request: Request) {\n  const body = await request.json();\n  const parsed = loginSchema.safeParse(body);\n  if (!parsed.success) {\n    return NextResponse.json({ error: "Invalid request" }, { status: 400 });\n  }`],
  ["typescript", `export async function requireUser() {\n  const session = await auth();\n  if (!session?.user) throw new Error("Unauthorized");\n  return session.user;\n}`],
  // Middleware.
  ["typescript", `export function middleware(request: NextRequest) {\n  const token = request.cookies.get("session")?.value;\n  if (!token) {\n    return NextResponse.redirect(new URL("/login", request.url));\n  }\n  return NextResponse.next();\n}`],
  ["typescript", `export const config = {\n  matcher: ["/dashboard/:path*", "/settings/:path*"],\n};`],
  ["typescript", `const isPublic = PUBLIC_PATHS.some((path) => pathname.startsWith(path));\nif (isPublic) return NextResponse.next();\n\nconst session = await getToken({ req: request });\nif (!session) return NextResponse.redirect(loginUrl);`],
  ["typescript", `, { status: 401 });\n  }\n  const payload = await verifyJwt(token);\n  if (!payload) {\n    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });\n  }`],
  // Express and Passport.
  ["javascript", `passport.use(new LocalStrategy(async (username, password, done) => {\n  try {\n    const user = await User.findOne({ username });\n    if (!user) return done(null, false);\n    const ok = await user.verifyPassword(password);\n    return done(null, ok ? user : false);\n  } catch (err) {\n    return done(err);\n  }\n}));`],
  ["javascript", `passport.serializeUser((user, done) => done(null, user.id));\npassport.deserializeUser(async (id, done) => {\n  const user = await User.findById(id);\n  done(null, user);\n});`],
  ["javascript", `function ensureAuthenticated(req, res, next) {\n  if (req.isAuthenticated()) return next();\n  res.redirect('/login');\n}`],
  ["javascript", `router.post('/login', passport.authenticate('local', { failureRedirect: '/login' }), (req, res) => {\n  res.redirect('/');\n});`],
  ["javascript", `app.use(session({\n  secret: process.env.SESSION_SECRET,\n  resave: false,\n  saveUninitialized: false,\n  cookie: { secure: true, httpOnly: true },\n}));`],
  ["javascript", `const authHeader = req.headers.authorization;\nif (!authHeader || !authHeader.startsWith('Bearer ')) {\n  return res.status(401).json({ message: 'Missing token' });\n}\nconst token = authHeader.split(' ')[1];`],
  ["javascript", `router.get('/logout', (req, res, next) => {\n  req.logout((err) => {\n    if (err) return next(err);\n    res.redirect('/');\n  });\n});`],
  ["javascript", `module.exports = function requireRole(role) {\n  return (req, res, next) => {\n    if (!req.user || req.user.role !== role) return res.sendStatus(403);\n    next();\n  };\n};`],
  // Django settings and views.
  ["python", `AUTH_PASSWORD_VALIDATORS = [\n    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},\n    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},\n    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},\n]`],
  ["python", `INSTALLED_APPS = [\n    "django.contrib.admin",\n    "django.contrib.auth",\n    "django.contrib.contenttypes",\n    "django.contrib.sessions",\n    "django.contrib.messages",\n]`],
  ["python", `SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]\nDEBUG = os.environ.get("DJANGO_DEBUG") == "1"\nALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "").split(",")`],
  ["python", `LOGIN_URL = "login"\nLOGIN_REDIRECT_URL = "home"\nLOGOUT_REDIRECT_URL = "login"\nSESSION_COOKIE_SECURE = True`],
  ["python", `def login_view(request):\n    form = LoginForm(request.POST or None)\n    if request.method == "POST" and form.is_valid():\n        user = authenticate(request, username=form.cleaned_data["username"], password=form.cleaned_data["password"])\n        if user is not None:\n            login(request, user)\n            return redirect("home")\n    return render(request, "accounts/login.html", {"form": form})`],
  ["python", `@login_required\ndef profile(request):\n    return render(request, "accounts/profile.html", {"user": request.user})`],
  ["python", `class LoginForm(forms.Form):\n    username = forms.CharField(max_length=150)\n    password = forms.CharField(widget=forms.PasswordInput)\n\n    def clean_username(self):\n        return self.cleaned_data["username"].strip().lower()`],
  ["python", `from django.contrib.auth import authenticate, login, logout\nfrom django.contrib.auth.decorators import login_required\nfrom django.shortcuts import redirect, render`],
  ["python", `    if not request.user.is_authenticated:\n        return HttpResponseForbidden()\n    token = request.headers.get("Authorization", "")\n    if not token.startswith("Bearer "):\n        return JsonResponse({"detail": "missing token"}, status=401)`],
  // A Go handler and a Java filter.
  ["go", `func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {\n\tvar req loginRequest\n\tif err := json.NewDecoder(r.Body).Decode(&req); err != nil {\n\t\thttp.Error(w, "bad request", http.StatusBadRequest)\n\t\treturn\n\t}\n\tuser, err := s.users.Authenticate(r.Context(), req.Email, req.Password)`],
  ["go", `func requireAuth(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\ttoken := r.Header.Get("Authorization")\n\t\tif token == "" {\n\t\t\thttp.Error(w, "unauthorized", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}`],
  ["go", `\tif err != nil {\n\t\thttp.Error(w, "invalid credentials", http.StatusUnauthorized)\n\t\treturn\n\t}\n\tsession, _ := s.store.Get(r, "session")\n\tsession.Values["user_id"] = user.ID`],
  ["java", `@Override\nprotected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)\n    throws ServletException, IOException {\n  String header = request.getHeader("Authorization");\n  if (header == null || !header.startsWith("Bearer ")) {\n    chain.doFilter(request, response);\n    return;\n  }`],
  ["csharp", `[Authorize]\n[HttpGet("me")]\npublic async Task<IActionResult> Me()\n{\n    var user = await _userManager.GetUserAsync(User);\n    if (user == null) return Unauthorized();\n    return Ok(new { user.Email, user.UserName });\n}`],
];

// GitLab #2330, 383-S3-1: a generated grid of credential-named values. Each case is one
// code fragment holding a made-up value tied to a credential name, followed by an ordinary neighbouring statement:
// names (six per language, in its case style) x value shapes (one literal, concatenation over lines, a wrapped call
// default, `||` / `??` / ternary / elvis defaults, templates and interpolation, triple-quoted, raw and verbatim strings,
// a number) x layouts (same line, value on the next line, keyless start, property, argument, function or getter body,
// class member, comment) x ten formats of six language families.
interface GridCase { id: string; format: string; fragment: string; value: string; neighbourKept: boolean; /** The copy starts inside an interpolation: its quote is withheld. */ inside: boolean }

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

// What is left of an interpolation after the token that differs: `${f(x)}`, `${a[i]}`, `${a.base}`, `${x + host}` and
// the operator form of the same. [how the string the copy starts inside closes, how the one it ends inside opens].
const INTERPOLATION_TAILS = [")", "]", ".base", "host", "+ host"];
const INSIDE_A_STRING: Record<string, [string, string]> = {
  typescript: ["`;", "const tail = `"], tsx: ["`;", "const tail = `"], python: ['"""', 'tail = f"""'], kotlin: ['"""', 'val tail = """'],
  csharp: ['\n""";', 'var tail = $"""'],
};

/** Every case of the grid: names x value shapes x layouts, per language. Each value is made up and unique to its case. */
function gridCases(): GridCase[] {
  const cases: GridCase[] = [];
  let serial = 0;
  for (const lang of LANGS) {
    const add = (label: string, body: string, value: string, neighbourKept = lang.neighbourKept): void => {
      cases.push({ id: `${lang.format}/${label}`, format: lang.format, fragment: `${body}\n${lang.neighbour}`, value, neighbourKept, inside: false });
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
      // 383-S3-1: the copy starts inside an interpolation of a string that runs over lines, after the token that
      // differs, and ends inside a later one. The first string's text, the value in it, is then outside any literal.
      const strings = INSIDE_A_STRING[lang.format];
      if (strings) {
        for (const start of INTERPOLATION_TAILS) {
          const value = `Zq${(serial++).toString(36)}k3Hd6Wy5`;
          cases.push({ id: `${lang.format}/${name}/inside-interpolation/${start}`, format: lang.format, fragment: `${start}}/hook?${name}=${value}${strings[0]}\n${lang.neighbour}\n${strings[1]}\n  tail text`, value, neighbourKept: false, inside: true });
        }
      }
    }
  }
  return cases;
}

const SLASH_FORMAT = "The cloned text is not quoted (format: typescript): this is JavaScript-family source code, in which a `/` starts either a division or a regular expression, and this report has no sure way to tell strings from code in it, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
const MARKUP_FORMAT = "The cloned text is not quoted (format: tsx): this is source code in a format that can mix markup with code, and without the lines above the copy this report has no sure way to tell markup text from the strings in it, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";

describe("the reviewers' shapes: a value tied to a credential name is hidden wherever its line breaks (383-S3-1)", () => {
  // [label, format, fragment]. Rounds 3 and 4 of the security review, and the acceptance verifier's three probes.
  const SHAPES: Array<[string, string, string]> = [
    ["r4 a function named for a credential, TypeScript", "typescript", `export function getSigningKey(): string {\n  return "${V}";\n}`],
    ["r4 a function named for a credential, Python", "python", `def get_secret_key():\n    return "${V}"`],
    ["r4 a function named for a credential, Go", "go", `func signingKey() string {\n\treturn "${V}"\n}`],
    ["r4 a concatenation split over lines, Java", "java", `private static final String PRIVATE_KEY = "MIIEvQIBADANBgkqhkiG9w0" +\n    "${V}";`],
    ["r4 a wrapped call default, Python", "python", `SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY',\n                            'django-insecure-${V}')`],
    ["r4 a default after ||", "typescript", `const signingKey = env("SIGNING_KEY")\n  || "${V}";`],
    ["r4 a typed field whose = wraps", "typescript", `  private readonly signingKey: string\n    = "${V}";`],
    ["r4 a keyless first line that continues", "java", ` = "MIIEvQIBADANBgkqhkiG9w0" +\n    "${V}";`],
    ["r4 control: a default parameter", "typescript", `function checkPassword(p = "${V}") {`],
    ["r4 control: optional chaining", "typescript", `const u = credentials?.user ?? "admin:${V}";`],
    ["r4 control: destructuring", "typescript", `const { password = "${V}" } = opts;`],
    ["r4 control: Clojure", "clojure", `(def signing-key "${V}")`],
    ["r4 control: a Prettier-wrapped concatenation", "typescript", `const privateKey =\n  "MIIEvQIBADANBgkqhkiG9w0" +\n  "${V}";`],
    ["r3 the same line", "typescript", `export const signingKey = "${V}";`],
    ["r3 a break after =", "typescript", `export const signingKey =\n  "${V}";`],
    ["r3 a passphrase wrapped", "typescript", `const webhookPassphrase =\n  "${V}";`],
    ["r3 an object key wrapped", "typescript", `const cfg = {\n  privateKey:\n    "${V}",\n};`],
    ["r3 a short value after auth", "typescript", `const auth = "abc12";`],
    ["r3 a short value wrapped", "typescript", `const password =\n  "abc12";`],
    ["r3 a template body", "typescript", `const password = \`\n${V}\n\`;`],
    // With a statement after it: a copy that ENDS at a long literal is withheld by the end-of-copy backstop.
    ["r3 a triple-quoted body", "python", `PASSWORD = """\n${V}\n"""\nDEBUG = True`],
    ["r3 a comment", "typescript", `// signing key: ${V}`],
    ["r3 an api key wrapped", "typescript", `export const apiKey =\n  "${V}";`],
    ["verifier: a member of a credential-named object, wrapped", "typescript", `secrets.stripe =\n  "${V}";`],
    ["verifier: the same member on one line", "typescript", `secrets.stripe = "${V}";`],
    ["verifier: a deeper member, wrapped", "typescript", `config.secrets.webhook =\n  "${HEX}";`],
    ["verifier: a concatenation continued twice", "typescript", `const privateKey = "-----BEGIN KEY-----" +\n  "${V}" +\n  "${V}2";`],
    ["verifier: a key body in four lines", "typescript", `const privateKey =\n  "-----BEGIN RSA PRIVATE KEY-----\\n" +\n  "${PEM}\\n" +\n  "${PEM}\\n" +\n  "-----END RSA PRIVATE KEY-----";`],
    ["verifier: a member of a credential-named class", "typescript", `class Secrets {\n  static webhook = "${HEX}";\n}`],
    ["verifier: a member of a credential-named Python class", "python", `class Credentials:\n    stripe = "${V}"`],
    ["verifier: a member of a credential-named enum", "typescript", `enum Secret {\n  Stripe = "${V}",\n}`],
    ["verifier: a trailing comment", "typescript", `foo(); // password: ${V}`],
    ["verifier: an array of tokens", "typescript", `const tokens = [\n  "${V}",\n];`],
    ["verifier: a wrapped call argument", "typescript", `setPassword(\n  "${V}",\n);`],
  ];
  it.each(SHAPES)("%s", (_label, format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    for (const value of [V, HEX, PEM, "abc12"]) expect(evidence).not.toContain(value);
    // A preview with the value hidden, not a withheld quote.
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).toContain("[REDACTED]");
  });

  it("keeps the two shapes the rulings leave to the general redactor: no credential name governs the value", () => {
    // `interface X { password?: string }` and `import { token }` are statements of their own; the value's statement names nothing.
    expect(evidenceOf("typescript", `interface X { password?: string; }\nconst x = {\n  stripe: "${V}",\n};`)).toContain(V);
    expect(evidenceOf("typescript", `import { token } from "./t"; const t2 =\n  "${V}";`)).toContain(V);
  });
});

describe("(a) the lexer reads whole literals and comments across lines, in each language family", () => {
  // [format, fragment]: the value sits in a statement that names a credential; `KEPT` sits in a later statement that
  // names none. A lexer that loses its place prints the value or hides KEPT.
  const LEXED: Array<[string, string]> = [
    ["typescript", `const password = "a\\"b // ${V}";\nconst k = "KEPT";`],
    ["typescript", `const re = /"/; const password = "${V}";\nconst k = "KEPT";`],
    ["typescript", `const password = \`a \${ \`b \${c}\` } ${V}\`;\nconst k = "KEPT";`],
    ["typescript", `const password =\r\n  "${V}";\r\nconst k = "KEPT";`],
    ["typescript", `const password = '${V}'; /* a "quote' in a comment */\nconst k = "KEPT";`],
    ["typescript", `const [token, setToken] = useState<string>("${V}");\nconst k = "KEPT";`],
    ["typescript", `const f = <T extends object>(password: T) => "${V}";\nconst k = "KEPT";`],
    ["python", `password = f"{d["k"]}${V}"\nk = "KEPT"`],
    ["python", `password = rb'\\'${V}'  # it's a "comment"\nk = "KEPT"`],
    ["python", `PASSWORD = '''\n"""${V}\n'''\nk = "KEPT"`],
    ["go", `var password = \`a "quoted" \\\n${V}\`\nvar q = '"'\nvar k = "KEPT"`],
    ["java", `String password = """\n    a "quoted" ${V}\n    """;\nchar q = '"';\nString k = "KEPT";`],
    ["kotlin", `val password = "\${if (a) "x" else "y"}${V}";\nval k = "KEPT"`],
    ["kotlin", `val password = """\n"a" \${map["k"]} ${V}\n""";\nval k = "KEPT"`],
    ["csharp", `var password = @"a""b\\${V}";\nvar p2 = "KEPT";`],
    ["csharp", `var password = $@"x{y["k"]}${V}";\nvar p2 = "KEPT";`],
    ["csharp", `var password = """"\n  a """ ${V}\n  """";\nvar p2 = "KEPT";`],
    ["rust", `let api_key = r##"a "# ${V}"##; let q = b'\\''; let l: &'static str = "KEPT";`],
    ["rust", `fn password<'a>() -> &'a str {\n    "${V}"\n}\nconst K: &str = "KEPT";`],
    ["cpp", `const char* password = R"key(a )" ${V})key"; int n = 1'000; char q = '"';\nconst char* k = "KEPT";`],
    ["cpp", `#define API_KEY "${V}"\nconst char* k = "KEPT";`],
    ["clojure", `(def c \\") (def signing-key "a \\" ${V}") ; it's "a comment\n(def k "KEPT")`],
  ];
  it.each(LEXED)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    expect(evidence).toContain("KEPT");
  });
});

describe("(b) the statement that names a credential owns every literal in it", () => {
  // [format, fragment]: `KEPT`, where present, is in a statement that names no credential.
  const OWNED: Array<[string, string]> = [
    ["typescript", `const getSigningKey = () => {\n  return "${V}";\n};\nconst k = "KEPT";`],
    ["typescript", `export const getSigningKey = () =>\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `class A {\n  getPassword() {\n    return "${V}";\n  }\n  other() { return "KEPT"; }\n}`],
    ["typescript", `class A {\n  get signingKey() {\n    const stage = load();\n    return "${V}";\n  }\n}\nconst k = "KEPT";`],
    ["typescript", `switch (kind) {\n  case "password":\n    log(kind);\n    return "${V}";\n  case "user":\n    return "KEPT";\n}`],
    ["typescript", `client\n  .setApiKey("${V}")\n  .setRegion("eu");\nconst k = "KEPT";`],
    ["typescript", `const user = "u", password = "${V}";\nconst k = "KEPT";`],
    ["typescript", `process.env.SECRET_KEY ||= "${V}";\nconst k = "KEPT";`],
    ["typescript", `const pairs = [["password", "${V}"], ["user", "u"]];\nconst k = "KEPT";`],
    ["typescript", `export default {\n  secret:\n    "${V}",\n  name: "KEPT",\n};`],
    ["typescript", `if ("${V}" === password) ok();\nconst k = "KEPT";`],
    ["typescript", `if (!apiKey) {\n  return "${V}";\n}\nconst k = "KEPT";`],
    ["typescript", `@Secret("${V}")\nclass X {}\nconst k = "KEPT";`],
    ["typescript", `// production password below\nconst x =\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `const x = "${V}"; // the api key\nconst k = "KEPT";`],
    ["typescript", `const signingKeys: Record<string, string> = { a: "${V}" };\nconst k = "KEPT";`],
    ["python", `class Config:\n    SECRET_KEY = "${V}"\n    NAME = "KEPT"`],
    ["python", `def get_secret():\n    def inner():\n        return "${V}"\n    return inner\n\nk = "KEPT"`],
    ["python", `def get_secret_key(): return "${V}"\nk = "KEPT"`],
    ["python", `connect(user="app",\n        password="${V}")\nk = "KEPT"`],
    ["python", `if not SECRET_KEY:\n    SECRET_KEY = "${V}"\nk = "KEPT"`],
    ["python", `PASSWORDS = [\n    "${V}",\n]\nk = "KEPT"`],
    ["python", `x = {"password":\n     "${V}", "name": "KEPT"}`],
    ["python", `class Credentials:\n\tstripe = "${V}"\n\ndef other():\n\treturn "KEPT"`],
    ["go", `func (c *Config) Password() string {\n\treturn "${V}"\n}\n\nvar k = "KEPT"`],
    ["go", `var (\n\tname = "n"\n\tsigningKey = "${V}"\n)\nvar k = "KEPT"`],
    ["go", `os.Setenv("API_KEY", "${V}")\nk := "KEPT"`],
    ["go", `m := map[string]string{\n\t"password": "${V}",\n\t"user": "KEPT",\n}`],
    ["go", `switch kind {\ncase "password":\n\tlog(kind)\n\treturn "${V}"\ncase "user":\n\treturn "KEPT"\n}`],
    ["java", `@Value("\${jwt.secret:${V}}")\nprivate String x;\nString k = "KEPT";`],
    ["java", `String v = "${V}".equals(password) ? "a" : "b";\nString k = "KEPT";`],
    ["csharp", `public string ApiKey { get; set; }\n    = "${V}";\nstring k = "KEPT";`],
    ["csharp", `var d = new Dictionary<string, string> { { "ApiKey", "${V}" }, { "User", "KEPT" } };`],
    ["rust", `impl Secrets {\n    const KEY: &'static str = "${V}";\n}\nconst K: &str = "KEPT";`],
    ["kotlin", `val signingKey: String\n    get() = "${V}"`],
    ["clojure", `(def config {:password "${V}" :user "u"})\n(def k "KEPT")`],
    ["cpp", `std::string password{"${V}"};\nconst char* k = "KEPT";`],
    // A credential label beside its value: a name/value pair, and an object in the same argument list.
    ["typescript", `const header = { name: "Authorization", value: "${V}" };\nconst k = "KEPT";`],
    ["typescript", `const env = [\n  { name: "API_KEY", value: "${V}" },\n  { name: "REGION", value: "eu" },\n];\nconst k = "KEPT";`],
    ["typescript", `client.login({ password }, "${V}");\nconst k = "KEPT";`],
    ["python", `HEADER = {"name": "Authorization", "value": "${V}"}\nk = "KEPT"`],
    ["go", `h := Header{Name: "Authorization", Value: "${V}"}\nk := "KEPT"`],
    ["csharp", `var h = new Header { Name = "Authorization", Value = "${V}" };\nvar k = "KEPT";`],
    ["rust", `let h = Header { name: "Authorization", value: "${V}" };\nlet k = "KEPT";`],
  ];
  it.each(OWNED)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    if (fragment.includes("KEPT")) expect(evidence).toContain("KEPT");
    expect(evidence.endsWith(NOTE_NAMED)).toBe(true);
  });

});

describe("(d) the opening statement of a copy whose name is outside the copied text", () => {
  const OPENING: Array<[string, string]> = [
    ["typescript", `= "${V}";\nconst k = "KEPT";`],
    ["typescript", `=\n  "pre-" +\n  "${V}";\nconst k = "KEPT";`],
    ["typescript", `"${V}";\nconst k = "KEPT";`],
    ["typescript", `("${V}"));\nconst k = "KEPT";`],
    ["typescript", `mode, "${V}");\nconst k = "KEPT";`],
    ["typescript", `return "${V}";\n}\nconst k = "KEPT";`],
    ["typescript", `= () => {\n  return "${V}";\n};\nconst k = "KEPT";`],
    ["typescript", `= {\n  stripe: "${V}",\n};\nconst k = "KEPT";`],
    ["python", `():\n    stage = load()\n    return "${V}"\n\nk = "KEPT"`],
    ["python", `'STAGE_VALUE',\n    '${V}',\n    strict)\nk = "KEPT"`],
    ["go", `string = "${V}"\nvar k = "KEPT"`],
    ["go", `time.Duration = "${V}"\nvar k = "KEPT"`],
    ["kotlin", `by lazy { "${V}" }`],
    ["clojure", `other "${V}"))\n(def k "KEPT")`],
    ["cpp", `"${V}";\nconst char* k = "KEPT";`],
  ];
  it.each(OPENING)("%s: %j", (format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    if (fragment.includes("KEPT")) expect(evidence).toContain("KEPT");
    expect(evidence.endsWith(NOTE_HEADLESS)).toBe(true);
  });

  it("does not read a statement that starts with its own word, a directive, an element or an annotation as opened partway", () => {
    for (const [format, fragment] of [
      ["typescript", `"use client";\n\nimport { useState } from "react";`],
      ["typescript", `'use strict'\nconst label = "Sign in";`],
      ["typescript", `const label = "Sign in";`],
      ["java", `@GetMapping("/orders")\npublic List<Order> orders() {\n  return service.all("open");\n}`],
      ["python", `LOGIN_URL = "login"\nPAGE_SIZE = 20`],
      ["cpp", `#include "orders.h"\nint n = 3;`],
      ["clojure", `(defn handler [req]\n  (respond "ok"))`],
    ] as const) expect(evidenceOf(format, fragment)).toBe(fragment.replace(/\n/g, " / "));
  });
});

describe("(e) a credential-named word with no literal in its statement is quoted as written (383-R4-1)", () => {
  it.each([
    `if (!token) return null;`,
    `const { user } = useAuth();`,
    `<AuthProvider>`,
    `const session = await auth();`,
    `return verifyPassword(input, hash);`,
    `export const authOptions: NextAuthOptions = {`,
    `"use client";`,
    `export class AuthService {\n  constructor(private readonly users: UserStore) {}\n}`,
    `import { authMiddleware } from "./middleware";\napp.use(authMiddleware);`,
  ])("%j", (fragment) => {
    // `return …` opens the copy partway, which matters only when it holds a literal: here it holds none.
    expect(evidenceOf("typescript", fragment)).toBe(fragment.replace(/\n/g, " / "));
  });

  // The floors a later change has to keep, by format since ruling 5 (2026-11-30) withheld the JavaScript family.
  // MEASURED on the corpus below: 34 fragments are tsx, javascript or typescript and a finding quotes none of them,
  // by design; the other 14 (python, go, java, csharp) all keep a preview, 4 of them with no placeholder. Before the
  // JavaScript family was withheld all 48 kept a preview (23 with no placeholder); at b06df5c2 (the line rule) 17 (14).
  it("keeps a preview for every corpus fragment outside the JavaScript family, and withholds that family by format", () => {
    expect(AUTH_FLOW_CORPUS.length).toBe(48);
    const family = AUTH_FLOW_CORPUS.filter(([format]) => KEPT_FOR_2400.has(format));
    const code = AUTH_FLOW_CORPUS.filter(([format]) => !KEPT_FOR_2400.has(format));
    expect([family.length, code.length]).toEqual([34, 14]);
    for (const [format, fragment] of family) expect(findingOf(format, fragment)).toBe(format === "typescript" ? SLASH_FORMAT : MARKUP_FORMAT.replace("tsx", format));
    const quoted = code.map(([format, fragment]) => findingOf(format, fragment));
    expect(quoted.filter((evidence) => WITHHELD.test(evidence))).toEqual([]);
    expect(quoted.filter((evidence) => !evidence.includes("[REDACTED]")).length).toBeGreaterThanOrEqual(4);
    // The rule kept for GitLab #2400 still gives every JavaScript-family fragment a preview.
    expect(family.map(([format, fragment]) => evidenceOf(format, fragment)).filter((evidence) => WITHHELD.test(evidence))).toEqual([]);
  });
});

describe("(f) the sentence of a withheld quote states what happened to this clone, and nothing else", () => {
  const INCOMPLETE = "The cloned text is not quoted (format: typescript): a string or comment in the copied text is not complete (the copy starts or ends partway through one, or a quote mark has no partner), so the check that hides credential values had no sure way to tell this copy's strings from its code, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const UNPAIRED = "The cloned text is not quoted (format: typescript): the brackets in the copied text do not pair up (a closing bracket does not match the bracket open before it), so the check that hides credential values had no sure way to tell where this copy's statements begin and end, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  it.each([
    ["a quote mark with no partner in markup text", `<p>Don't share ${V}</p>`],
    ["a copy that starts inside a template", `path}/x\`;\nconst password = "${V}";`],
    ["a copy that starts inside a template, before its interpolation", `/users/\${id}?key=${V}\`;\nconst k = 1;`],
    ["a copy that starts inside a block comment", `the password is ${V} */\nconst k = 1;`],
    ["a copy that ends inside a block comment", `const k = 1; /* password ${V}`],
    ["a copy that ends inside a string", `const password = "${V}`],
  ])("incomplete literal: %s", (_label, fragment) => {
    expect(evidenceOf("typescript", fragment)).toBe(INCOMPLETE);
  });
  it.each([
    ["a square bracket closing a round one", `const a = (b];\nconst password = "${V}";`],
    ["a brace closing a round bracket", `call(a, { b: 1 );\nconst password = "${V}";`],
  ])("unpaired brackets: %s", (_label, fragment) => {
    expect(evidenceOf("typescript", fragment)).toBe(UNPAIRED);
  });
  // 383-S3-1, the lexer's state at the start. MEASURED 2026-11-29 with real jscpd: a clone starts directly after the
  // token that differs, which can be a token inside an interpolation. Read as code, the interpolation's `}` has no
  // opener, the string's text (`passphrase=…`) is words, and when the copy ends inside a later such string every
  // delimiter pairs up. Each row holds the made-up value and an ordinary neighbouring token; the quote is withheld.
  const UNCERTAIN = "The cloned text is not quoted (format: typescript): the copy closes a brace that it does not open and later holds a multi-line string that can carry code inside it, so the check that hides credential values had no sure way to tell whether this copy starts inside such a string, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const AT_OPENER = "The cloned text is not quoted (format: python): the copy starts at a point where a multi-line string from above it could end, or where the code embedded in one could begin, so the check that hides credential values had no sure way to tell whether this copy starts inside such a string, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const INSIDE: Array<[string, string, string]> = [
    // [what the copy starts with, format, fragment]
    ["`}` of a template interpolation", "typescript", `}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \`\n  tail`],
    ["`)}`: the argument differs in `${f(x)}`", "typescript", `)}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["`]}`: the index differs in `${a[i]}`", "typescript", `]}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["`.base}`: the object differs in `${a.base}`", "typescript", `.base}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["an identifier: the operator differs in `${a + b}`", "typescript", `b}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["an operator: the left side differs in `${a + b}`", "typescript", `+ b}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["a whole template inside the interpolation", "typescript", `? \`a\` : b}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    // Two closers of its own, the inner template's and the outer one's, so it need not end inside a third.
    ["a nested template's interpolation", "typescript", `)} inner\`} passphrase=${V}\`;\nconst neighbour_7 = 1;`],
    ["a block inside the interpolation", "typescript", `return x; })}/hook?passphrase=${V}\`;\nconst neighbour_7 = 1;\nconst note = \``],
    ["Python: `)}` in a triple-quoted f-string", "python", `)}/hook?passphrase=${V}"""\nneighbour_7 = 1\nnote = f"""`],
    ["Python: a format spec `:>10}`", "python", `:>10}/hook?passphrase=${V}"""\nneighbour_7 = 1\nnote = f"""`],
    ["Python: `[\"k\"]}`, the nested quotes of 3.12", "python", `["k"]}/hook?passphrase=${V}'''\nneighbour_7 = 1\nnote = rf'''`],
    ["Kotlin: `)}` in a raw string", "kotlin", `)}/hook?passphrase=${V}"""\nval neighbour_7 = 1\nval note = """`],
    ["C#: `)}` in a raw interpolated string", "csharp", `)}/hook?passphrase=${V}\n""";\nvar neighbour_7 = 1;\nvar note = $"""`],
  ];
  it.each(INSIDE)("uncertain start: a copy that starts with %s and ends inside a later string", (_label, format, fragment) => {
    expect(evidenceOf(format, fragment)).toBe(UNCERTAIN.replace("typescript", format));
  });
  it.each([
    ["Python: the text before `{x}` differs", "python", `{host}/hook?passphrase=${V}"""\nneighbour_7 = 1\nnote = f"""`],
    ["C#: the text before `{x}` differs", "csharp", `{host}/hook?passphrase=${V}\n""";\nvar neighbour_7 = 1;\nvar note = $"""`],
    ["Kotlin: the text before `$name` differs", "kotlin", `$host/hook?passphrase=${V}"""\nval neighbour_7 = 1\nval note = """`],
  ])("uncertain start at an interpolation's opener: %s", (_label, format, fragment) => {
    expect(evidenceOf(format, fragment)).toBe(AT_OPENER.replace("python", format));
  });
  it("refuses the other ways into a string by the rules it already has, and leaves ordinary code alone", () => {
    // JavaScript and Kotlin: the text before `${x}` differs, so the copy starts at `${`, which is no code.
    expect(evidenceOf("typescript", `\${host}/hook?passphrase=${V}\`;\nconst note = \``)).toBe(INCOMPLETE);
    expect(evidenceOf("kotlin", `\${host}/hook?passphrase=${V}"""\nval note = """`)).toBe(INCOMPLETE.replace("typescript", "kotlin"));
    // A string that ends at its line end: the copy's first line holds an odd number of quote marks.
    expect(evidenceOf("python", `)}/hook?passphrase=${V}" + "x"\nneighbour_7 = 1`)).toBe(INCOMPLETE.replace("typescript", "python"));
    expect(evidenceOf("kotlin", `)}/hook?passphrase=${V}"\nval neighbour_7 = 1`)).toBe(INCOMPLETE.replace("typescript", "kotlin"));
    expect(evidenceOf("csharp", `)}/hook?passphrase=${V}";\nvar neighbour_7 = 1;`)).toBe(INCOMPLETE.replace("typescript", "csharp"));
    // C# verbatim: its closing quote reads as the opener of a string that has to end on that line, and does not.
    expect(evidenceOf("csharp", `)}/hook?passphrase=${V}\n";\nvar neighbour_7 = 1;\nvar note = $@"\n  tail`)).toBe(INCOMPLETE.replace("typescript", "csharp"));
    // Ordinary code: a brace the copy does not open with no such string after it, a template before it, a language with
    // no interpolation, and a Python or C# copy that starts at `{` with no string that runs over lines.
    expect(evidenceOf("typescript", "const label = `plain`;\n}\nconst k = 1;")).toBe("const label = `plain`; / } / const k = 1;");
    expect(evidenceOf("go", "}\nvar label = `plain`")).toBe("} / var label = `plain`");
    expect(evidenceOf("rust", `}\nlet label = r#"\nplain\n"#;`)).not.toMatch(WITHHELD);
    expect(evidenceOf("java", `}\nString label = """\n    plain\n    """;`)).not.toMatch(WITHHELD);
    expect(evidenceOf("csharp", `{\n    var label = "plain";\n}`)).not.toMatch(WITHHELD);
    expect(evidenceOf("csharp", `}\nvar label = $"plain {x}";`)).not.toMatch(WITHHELD);
  });

  // 383-S6-1 and 383-S7-1, the slash rule. A `/` divides or opens a regular expression, and the token before it
  // decides which. The lexer reads it one way only where the grammar leaves one way and withholds the quote elsewhere,
  // so a regular expression's quote marks are never read as code and code's are never swallowed into one. Rows 1 to 5
  // printed the value at b5750cb2a (a division after TypeScript's `value!` or after a property named like a keyword
  // was read as a regular expression that swallowed a backtick); rows 6 and 7 printed it at 99e470a8b.
  const AMBIGUOUS = "The cloned text is not quoted (format: typescript): a `/` in the copied text has no one sure reading where it stands (a division, the start of a regular expression, or part of markup), and the readings differ in where this copy's strings and brackets fall, so the check that hides credential values had no sure way to tell which of them is right, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const ENDS = "The cloned text is not quoted (format: typescript): the copy ends at the closing mark of a multi-line string, or a few plain words after it, and that mark can as well be the opening mark of a string that runs on below the copy, so the check that hides credential values had no sure way to tell whether the text before it was read in step, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const tail = `const neighbour_7 = 1;\nconst note = \``;
  // The copy ends inside a later template. Read in step, the last backtick opens a string that never closes.
  it.each([
    ["a division after `value!`", `const ratio = sizes.get(k)! / count; const signingKey = \`hooks/${V}\`;\n${tail}`],
    ["the same, at its smallest", `x = a! / b; signingKey = \`/${V}\`;\n${tail}`],
    ["the same, with a URL", `const share = parts.get(id)! / total; const webhookSecret = \`https://hooks.example.com/${V}\`;\n${tail}`],
    ["a division after a property named `of`", `x = obj.of / n; signingKey = \`/${V}\`;\n${tail}`],
    ["a division after a property named `in`", `x = obj.in / n; signingKey = \`/${V}\`;\n${tail}`],
    ["a division at a line start, then a regex with a backtick in an index", `const ratio = total\n  / weights[label.replace(/\`/g, "")];\nconst header = \`passphrase=${V}\`;\n${tail}`],
    ["a division after ++, then the same regex", `x = i++ / w[k.replace(/\`/g, "")];\nconst header = \`passphrase=${V}\`;\n${tail}`],
    ["a regex with a backtick inside an interpolation", `const line = \`\${label.replace(/\`/g, "")} passphrase=${V}\`;\n${tail}`],
  ])("the slash rule reads in step: %s", (_label, fragment) => {
    expect(evidenceOf("typescript", fragment)).toBe(INCOMPLETE.replace("typescript", "typescript"));
    // The same code with nothing cut off at the end is quoted, with the value hidden.
    const whole = evidenceOf("typescript", fragment.replace(tail, `const k = "KEPT";`));
    expect(whole).not.toMatch(WITHHELD);
    expect(whole).not.toContain(V);
    expect(whole).toContain("KEPT");
  });
  it.each([
    ["a name that is a keyword elsewhere (`of`)", `x = of / n; signingKey = \`/${V}\`;\n${tail}`],
    ["a regex after `)` holding a backtick", `if (ready) /\`/.test(label);\nconst header = \`passphrase=${V}\`;\n${tail}`],
    ["a regex after `!` holding a quote mark", `const ok = !/["']/.test(label); const signingKey = "${V}";`],
    ["a regex after `+` holding a quote mark", `const ok = "" + /"/.source; const signingKey = "${V}";`],
    ["a regex after a block's `}` holding a bracket", `function getSigningKey() {\n  return load();\n}\n/\\}/.test(label); const z = "${V}";`],
    ["a `/` after `}` with a bracket before the next one", `const signingKey = cond ? {} / 2 : ("${V}") / 3;`],
    ["a `/` where only a regex can stand, with no closing `/` on its line", `const signingKey = [/abc, "${V}"];`],
    ["a second unsure `/` after a scan that found no end", `x = i++ / w[k]; y = j++ / "${V}".length;`],
    ["an unsure `/` inside an interpolation", `const signingKey = \`\${a++ / b} \${"${V}"} \${c / d}\`;`],
  ])("the slash rule withholds: %s", (_label, fragment) => {
    expect(evidenceOf("typescript", fragment)).toBe(AMBIGUOUS);
  });
  it("the slash rule keeps the preview where a `/` has one reading", () => {
    for (const fragment of [
      `const half = width / 2;\nconst label = "Sign in";`,
      `const rate = bytes / 1024 / seconds;\nconst label = "Sign in";`,
      `const avg = (a + b) / 2; // mean\nconst r = Math.round((x / y) * 100) / 100 + "%";`,
      `const clean = label.replace(/["'\`]/g, "");\nconst k = "kept";`,
      `const m = html.match(/>"([^"]*)"</) || label.split(/[/\\\\]/);\nconst k = "kept";`,
      `if (ready) /re/.test(label);\nconst ok = !/^https?:/.test(url) && typeof /x/ === "object";`,
      `const box = \`<rect x="\${width / 2}" y="\${height / 2}"/>\`;`,
      `const text = \`\${a /* it's \` */ + b} \${list.filter((s) => /"/.test(s)).length}\`;\nconst k = "kept";`,
    ]) expect(evidenceOf("typescript", fragment)).toBe(fragment.replace(/\n/g, " / "));
    // A regular expression the lexer is sure of hides with its statement like any literal.
    expect(evidenceOf("typescript", `const signingKey = label.replace(/["'\`]/g, "${V}");`)).toBe(`const signingKey = label.replace([REDACTED], [REDACTED]); ${NOTE_NAMED}`);
    // The 16-character caps: a longer run is refused, not read as a word before a plain string.
    expect(evidenceOf("csharp", `var signingKey = ${"$".repeat(17)}"${V}";`)).toBe(INCOMPLETE.replace("typescript", "csharp"));
    expect(evidenceOf("cpp", `const char* signingKey = R"${"d".repeat(17)}(${V})${"d".repeat(17)}";`)).toBe(INCOMPLETE.replace("typescript", "cpp"));
  });

  // GitLab #2330, ruling 5: the formats that can mix markup with code quote no text. Markup text is not code, and a
  // copy made of an element's text with none of that element's tags in it gives no sign of being markup. The first two
  // rows are the inputs that still printed the value at a56aeeeef: two apostrophes that pair up around a container,
  // and one backtick in the text with the copy ending inside a later template after text that is not plain words.
  it.each([
    ["tsx", `don't share the token {mask('${V}')} if you can't`],
    ["tsx", `Press the \` key\nconst signingKey = \`${V}\`;\nconst note = \`tail: staging;`],
    ["tsx", `<p>Say "hi" {t("${V}")}</p>`],
    ["tsx", `<Input type="password" defaultValue="${V}" />;\nconst neighbour_7 = 1;`],
    ["jsx", `<td>password: ${V}</td>\nconst neighbour_7 = 1;`],
    ["javascript", `const signingKey = "${V}";\nconst neighbour_7 = 1;`],
    ["javascript", `module.exports = { render: () => <p>don't share {mask('${V}')} if you can't</p> };`],
  ])("a %s copy quotes no text: %j", (format, fragment) => {
    expect(findingOf(format, fragment)).toBe(MARKUP_FORMAT.replace("tsx", format));
  });
  // 383-S8-1: the three rows of the round-8 probe that still printed the value at aa35dd66a, where typescript was
  // quoted. A reserved-word property cut off from its `.` by a comment or a line end, and a regular expression that
  // opens a `for await` body, were each read the wrong way; the copy ends inside a template whose first words hold
  // punctuation, which the end-of-copy backstop did not count. Ruling 5: no further patch, typescript quotes no text.
  const probeTail = `\nconst f0 = 0;\nconst f1 = 1;\nconst f2 = 2;\nconst f3 = 3;\nconst f4 = 4;\nconst f5 = 5;\nconst note = \`see: docs, `;
  it.each([
    ["dotCommentKeyword", `const r = obj./* x */in / total; const signingKey = \`/${V}\`;${probeTail}`],
    ["dotNlKeywordPunct", `const r = obj.\n  in / total; const signingKey = \`/${V}\`;${probeTail}`],
    ["forAwaitRegex", `for await (const l of lines) /\`/.test(l) && n++;\nconst signingKey = \`${V}\`;${probeTail}`],
    ["an ordinary declaration", `const signingKey = "${V}";\nconst neighbour_7 = 1;`],
  ])("a typescript copy quotes no text: %s", (_label, fragment) => {
    expect(findingOf("typescript", fragment)).toBe(SLASH_FORMAT);
  });
  it("gives a format name jscpd does not use the data-file sentence, whatever it resembles", () => {
    for (const format of ["TypeScript", "TSX", "ts", "typescript ", "javascript2"]) {
      expect(findingOf(format, `const signingKey = "${V}";`)).toMatch(/^The cloned text is not quoted for this kind of file \(/);
    }
  });
  it("the rule kept for GitLab #2400 still reads typescript, with the value hidden", () => {
    expect(evidenceOf("typescript", `const signingKey = "${V}";\nconst neighbour_7 = 1;`)).toBe(`const signingKey = [REDACTED]; / const neighbour_7 = 1; ${NOTE_NAMED}`);
    expect(evidenceOf("typescript", `export const tree = build(AuthProvider, children);`)).toBe(`export const tree = build(AuthProvider, children);`);
  });

  // 383-S7-1, the backstop: whatever put a reading out of step, to end cleanly the copy has to end at (or a few words
  // after) the mark the lexer took for the close of its last long literal. That shape is withheld in every language
  // whose literals run over lines and carry code. The first row prints the value without it: markup text whose
  // element is not in the copy holds one backtick, and nothing else marks the reading as out of step.
  it.each([
    ["typescript", `Press the \` key\nconst signingKey = \`${V}\`;\n${tail}`],
    ["typescript", `Press the \` key\nconst signingKey = \`${V}\`;\n${tail}tail staging text `],
    ["typescript", `const signingKey = load();\nconst note = \`plain\``],
    ["python", `signing_key = load()\nnote = """plain"""`],
    ["kotlin", `val signingKey = load()\nval note = """plain"""`],
    ["csharp", `var signingKey = Load();\nvar note = """plain"""`],
  ])("ends at a long literal (%s): %j", (format, fragment) => {
    expect(evidenceOf(format, fragment)).toBe(ENDS.replace("typescript", format));
  });
  it("does not apply the backstop to a language whose strings carry no code, or to a copy that goes on after the literal", () => {
    expect(evidenceOf("go", "var label = `plain`")).toBe("var label = `plain`");
    expect(evidenceOf("java", `String label = """\n    plain\n    """`)).not.toMatch(WITHHELD);
    expect(evidenceOf("typescript", "const label = `plain`;")).toBe("const label = `plain`;");
  });
  // The copy starts AT a long literal: its first mark may close a string that began above the copy.
  it.each([
    ["typescript", `\`;\nconst signingKey = \`${V}\`;\n${tail}`],
    ["python", `"""\n${V}\n"""\nk = "KEPT"`],
    ["kotlin", `"""\nval signingKey = "${V}"\nval note = """`],
  ])("starts at a long literal (%s): %j", (format, fragment) => {
    expect(evidenceOf(format, fragment)).toBe(AT_OPENER.replace("python", format));
  });

  it("gives neither sentence to a clone that only starts or ends inside a bracket, and never claims a credential", () => {
    expect(evidenceOf("typescript", `a, b);\n}\nfoo({ c: [1,`)).toBe(`a, b); / } / foo({ c: [1,`);
    for (const sentence of [INCOMPLETE, UNPAIRED, UNCERTAIN, AT_OPENER, AMBIGUOUS, MARKUP_FORMAT, SLASH_FORMAT, ENDS]) expect(sentence).not.toMatch(/names a credential/);
  });

  // 383-R5-2: source code in a language with no lexer here is told so; only data, markup and unknown formats are told
  // they are that kind of file.
  const UNREAD = "The cloned text is not quoted (format: ruby): this is source code in a language whose string and comment syntax this report does not read yet, and code is quoted only after the credential values in it have been hidden, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  const DATA = "The cloned text is not quoted for this kind of file (format: yaml). Configuration, data, markup and query files hold credentials in many shapes that a quote may not hide reliably, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  it("tells a code language it does not read from a data file", () => {
    for (const format of ["ruby", "php", "swift", "scala", "dart", "perl", "lua", "elixir", "haskell", "vue", "bash"]) {
      expect(evidenceOf(format, `signing_key = "${V}"\nputs "neighbour_7"`)).toBe(UNREAD.replace("ruby", format));
    }
    for (const format of ["yaml", "json", "ini", "properties", "markup", "sql", "toml", "docker", "erb", "graphql", "markdown", "csv"]) {
      expect(evidenceOf(format, `signing_key: ${V}\nneighbour_7: 1`)).toBe(DATA.replace("yaml", format));
    }
    expect(evidenceOf("someformatjscpdaddslater", `signing_key: ${V}`)).toBe(DATA.replace("yaml", "someformatjscpdaddslater"));
  });

  it("says what a placeholder stands for, for each kind the quote shows and no other", () => {
    // A comment in the opening statement is hidden with its strings and numbers, and the note names it.
    expect(evidenceOf("typescript", `= compute(/* ${V} */ 4821);`)).toBe(`= compute([REDACTED] [REDACTED]); ${NOTE_HEADLESS}`);
    expect(NOTE_HEADLESS).toContain("each string, number and comment in the statement the copy opens partway through");
    expect(evidenceOf("typescript", `const signingKey = "${V}";`)).toBe(`const signingKey = [REDACTED]; ${NOTE_NAMED}`);
    expect(evidenceOf("typescript", `= compute("${V}");`)).toBe(`= compute([REDACTED]); ${NOTE_HEADLESS}`);
    expect(evidenceOf("typescript", `= compute("${V}");\nconst signingKey = "${V}";`)).toBe(`= compute([REDACTED]); / const signingKey = [REDACTED]; ${NOTE_BOTH}`);
    // No placeholder, no note; and a placeholder past the 240-character cut is not explained in a quote that lacks it.
    expect(evidenceOf("typescript", `const label = "Sign in";`)).toBe(`const label = "Sign in";`);
    const long = `${Array.from({ length: 12 }, (_, i) => `const label${i} = "ordinary text ${i}";`).join("\n")}\nconst password = "${V}";`;
    expect(evidenceOf("typescript", long)).not.toContain("Hidden as");
    expect(evidenceOf("typescript", long).endsWith("…")).toBe(true);
  });
});

describe("the allowlist", () => {
  it("reads fifteen jscpd formats as code and nothing else", () => {
    const read = ["javascript", "jsx", "typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "c", "cpp", "c-header", "cpp-header", "clojure"];
    for (const format of read) expect(quoteCodeClone(`const label = 1;`, format)).toBeDefined();
    // Quoted at b06df5c2, removed here: their literals or statements are not delimited by anything this lexer reads.
    for (const format of ["ruby", "perl", "lua", "elixir", "erlang", "haskell", "scala", "swift", "groovy", "dart", "r", "nim", "zig", "coffeescript", "fsharp", "vbnet", "ocaml", "julia", "crystal", "objectivec", "solidity", "yaml", "json", "markup", "sql", "toString", "constructor", "", undefined]) {
      expect(quoteCodeClone(`signing_key = "${V}"`, format)).toBeUndefined();
    }
    expect(evidenceOf("ruby", `signing_key = "${V}"\nputs "neighbour_7"`)).not.toMatch(/neighbour_7|q7Zx/);
  });

  it("holds a data file that jscpd files under a code format to the data rule", () => {
    const edn = { format: "clojure", lines: 12, tokens: 90, fragment: `{:db {:user "neighbour_7" :token ${V}}}`, firstFile: { name: "config/a.edn", start: 1, end: 12 }, secondFile: { name: "config/b.clj", start: 1, end: 12 } };
    for (const dup of [edn, { ...edn, firstFile: edn.secondFile, secondFile: edn.firstFile }, { ...edn, format: "c", firstFile: { ...edn.firstFile, name: "rom/a.Z80" } }]) {
      const [finding] = jscpdToFindings({ statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } }, duplicates: [dup] });
      expect(finding!.evidence).toMatch(/^The cloned text is not quoted for this kind of file \(format: (clojure|c)\)\. /);
    }
  });
});

describe("the generated grid: names x value shapes x layouts x languages (383-S3-1)", () => {
  const cases = gridCases();
  const formats = [...new Set(cases.map((row) => row.format))];

  it("covers ten formats of six families and several thousand cases", () => {
    expect(formats).toEqual(["typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "clojure", "cpp"]);
    expect(cases.filter((row) => !row.inside).length).toBe(3360);
    // Five formats interpolate strings that run over lines: 6 names x 5 ways into the interpolation each.
    expect(cases.filter((row) => row.inside).length).toBe(150);
    expect(new Set(cases.map((row) => row.id)).size).toBe(cases.length);
  });

  it("withholds every tsx case with the markup-format sentence: 510 cases, none prints", () => {
    const rows = cases.filter((row) => row.format === "tsx");
    expect(rows.length).toBe(510);
    for (const row of rows) expect(findingOf(row.format, row.fragment)).toBe(MARKUP_FORMAT);
  });

  it("withholds every typescript case with the JavaScript-family sentence: 510 cases, none prints", () => {
    const rows = cases.filter((row) => row.format === "typescript");
    expect(rows.length).toBe(510);
    for (const row of rows) expect(findingOf(row.format, row.fragment)).toBe(SLASH_FORMAT);
  });

  // For typescript this row reads the rule kept for GitLab #2400 (see evidenceOf); for the other eight, the finding.

  it.each(formats.filter((format) => format !== "tsx"))("%s: no case prints its value, every case keeps a preview unless it starts inside an interpolation, and the neighbouring statement is quoted", (format) => {
    const rows = cases.filter((row) => row.format === format);
    expect(rows.length).toBeGreaterThan(200);
    const printed: string[] = [], withheld: string[] = [], neighbourLost: string[] = [];
    for (const row of rows) {
      expect(row.fragment).toContain(row.value);
      const evidence = evidenceOf(row.format, row.fragment);
      if (evidence.includes(row.value)) printed.push(row.id);
      if (row.inside) {
        if (!/^The cloned text is not quoted \(format: [a-z]+\): the copy closes a brace that it does not open and later holds a multi-line string/.test(evidence)) withheld.push(row.id);
      } else if (WITHHELD.test(evidence)) withheld.push(row.id);
      // The cut at 240 characters can end the quote before the neighbour; only a whole quote is held to it.
      else if (row.neighbourKept && !evidence.includes("…") && !evidence.includes(`"neighbour_7"`)) neighbourLost.push(row.id);
    }
    expect(printed).toEqual([]);
    expect(withheld).toEqual([]);
    expect(neighbourLost).toEqual([]);
  });
});

describe("(g) the work grows in step with the input, on text built to make a lexer re-read", () => {
  // Counted steps, not seconds: each character and each token is visited a bounded number of times.
  // [format, what is repeated, what comes first]. A first part opens a scan that then never closes.
  const UNITS: Array<[string, string, string?]> = [
    ["typescript", '"'], ["typescript", "'"], ["typescript", "`"], ["typescript", "`${"], ["typescript", "${"], ["typescript", "("], ["typescript", "{"], ["typescript", "[{("], ["typescript", ")"], ["typescript", "}"],
    ["typescript", "/*"], ["typescript", "*/"], ["typescript", "//"], ["typescript", "<a "], ["typescript", "<a x={"], ["typescript", "<a>"], ["typescript", "</a>"], ["typescript", "a,"], ["typescript", "{a:1,"],
    ["typescript", "password = 1;\n"], ["typescript", "/ "], ["typescript", "= /"], ["typescript", "};\n"], ["typescript", "a: b<c, "], ["typescript", "{1;"], ["typescript", "x = {a: 1, "],
    ["python", '"""'], ["python", "x:\n "], ["python", "def f():\n"], ["python", "f'{"], ["python", "(\n"],
    ["csharp", '$"{'], ["csharp", '@"'], ["csharp", '"'], ["rust", "r#"], ["rust", "'a "], ["cpp", 'R"('], ["cpp", "1'0"],
    ["clojure", '(def a \\" '], ["go", "x := 1\n"], ["kotlin", '"${'], ["java", '"""'],
    // 383-R5-1: a regular-expression scan that finds no closing `/` on its line (`[` opens a class that never closes,
    // a backslash takes the next `/` with it), started again at every `/` of that line.
    ["typescript", "/["], ["typescript", "(/["], ["typescript", "/\\"], ["typescript", "= /[a"], ["typescript", "/[\\\n"], ["typescript", "/a/ /["],
    // One scan of every other kind that never closes: the rest of the copy is read once and the quote is withheld.
    ["typescript", "a ${b} ", "`"], ["typescript", "x ", "/* "], ["typescript", "b=c ", "<a "], ["typescript", "word ", "<a>"], ["typescript", "{`", "`${"], ["typescript", "x ", "= /["],
    ["python", "x\n", '"""'], ["python", "{x} ", "f'''"], ["kotlin", "${x} ", '"""'], ["java", "x\n", '"""'], ["go", "x\n", "`"],
    ["csharp", 'x"" ', '@"'], ["csharp", "{x} ", '$@"'], ["csharp", 'x"" ', '"""""'], ["csharp", "$"], ["csharp", "$@ "],
    ["rust", "x ", 'r###"'], ["rust", '"# ', 'r##"'], ["rust", "'\\"], ["cpp", ")x ", 'R"key('], ["cpp", 'R"abc '],
    ["clojure", "x ", '"'], ["python", "    x = 1\n", "def f():\n"],
    // 383-S6-1: the look-ahead from a `/` to the next quote mark, `/` and `}` on its line, at every `/` of a long line.
    ["typescript", "a / b + "], ["typescript", "a / b } "], ["typescript", "x) / "], ["typescript", "a / b ", "`${"], ["typescript", "/ } ", "`${"],
    ["typescript", "</a> n/a "], ["csharp", "$@"], ["cpp", "R\"dddddddddddddddd "],
    // 383-S7-1: an unsure `/` whose scan finds no end, at every `/` of a long line; and the slash rule inside an interpolation.
    ["typescript", "i++ /[ "], ["typescript", "} /[ "], ["typescript", "x) /[ "], ["typescript", "a! / b "], ["typescript", "of /[ "],
    ["typescript", "a++ /[ ", "`${"], ["typescript", "(/a/, ", "`${"], ["typescript", "<p>a/b</p>"],
  ];
  it.each(UNITS)("%s: %j repeated after %j", (format, unit, first = "") => {
    const steps = (length: number): number => {
      const meter = { steps: 0 };
      readCodeClone(first + unit.repeat(Math.ceil(length / unit.length)), format, meter);
      return meter.steps;
    };
    const small = steps(60_000), large = steps(120_000);
    expect(large).toBeLessThanOrEqual(6 * 120_000);
    expect(large).toBeLessThanOrEqual(2 * small + 64);
  });

  it("hides a value at the end of a megabyte of nested brackets and quotes", () => {
    const filler = `call(["a", { b: 'c' }], \`d \${e}\`);\n`;
    const fragment = `${filler.repeat(Math.ceil(1_000_000 / filler.length))}const password = "${V}";`;
    const quote = readCodeClone(fragment, "typescript")!;
    expect(quote.text!.endsWith("const password = [REDACTED];")).toBe(true);
    expect(quote.text!.length).toBe(fragment.length - V.length - 2 + "[REDACTED]".length);
  });
});
