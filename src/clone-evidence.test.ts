import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { CLONE_FILE_LIMIT, cloneEvidence, quoteClones, quoteCodeClone, readCodeClone, type CloneSource, type CredentialFileReadings } from "./clone-evidence.js";
import { credentialFileName, credentialName, credentialPathName } from "./credential-name.js";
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

// GitLab #2330, ruling 5: a finding does not quote the JavaScript family (javascript, jsx, tsx, typescript) from the
// copied text alone. Since GitLab #2400 it quotes them from the clone's two files, read by TypeScript's parser (the
// rows from "the two files a clone names" on); readCodeClone's own reading of the four is reached by no finding. The
// rows below that name one of them therefore read what that RULE answers (readCodeClone, composed into evidence by
// cloneEvidence exactly as a finding composes it), not what a finding shows; the tests on findingOf say what a finding
// shows without its files. Every other format goes through the finding.
const KEPT_FOR_2400 = new Set(["javascript", "jsx", "tsx", "typescript"]);
// GitLab #2401: the four formats added there are quoted from their files; judged alone a finding quotes nothing, so
// these rows read the rule, as they do for the JavaScript family. Block (w) says what a finding shows.
const RULE_ONLY = new Set(["dart", "solidity", "apex"]);
function evidenceOf(format: string, fragment: string): string {
  if (!KEPT_FOR_2400.has(format) && !RULE_ONLY.has(format)) return findingOf(format, fragment);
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
  // GitLab #2401: Dart (Flutter), Objective-C, Solidity and Apex.
  ["dart", `Future<void> login(String email, String password) async {\n  final response = await http.post(\n    Uri.parse('$baseUrl/auth/login'),\n    headers: {'Content-Type': 'application/json'},\n    body: jsonEncode({'email': email, 'password': password}),\n  );\n  if (response.statusCode != 200) throw Exception('Login failed');\n}`],
  ["dart", `class AuthService {\n  final FirebaseAuth _auth = FirebaseAuth.instance;\n\n  Stream<User?> get authState => _auth.authStateChanges();\n\n  Future<void> signOut() => _auth.signOut();\n}`],
  ["dart", `@override\nWidget build(BuildContext context) {\n  return Scaffold(\n    appBar: AppBar(title: const Text('Sign in')),\n    body: Padding(padding: const EdgeInsets.all(16), child: Text("Welcome back, \${user.name}")),\n  );\n}`],
  ["dart", `final emailPattern = RegExp(r'^[\\w.+-]+@[\\w-]+\\.[\\w.]+$');\n/* the login route\n   /* nested */ stays */\nconst loginRoute = "/login";`],
  ["solidity", `function transfer(address to, uint256 amount) public returns (bool) {\n    require(balances[msg.sender] >= amount, "Insufficient balance");\n    balances[msg.sender] -= amount;\n    balances[to] += amount;\n    emit Transfer(msg.sender, to, amount);\n    return true;\n}`],
  ["solidity", `modifier onlyOwner() {\n    require(msg.sender == owner, "Not the owner");\n    _;\n}`],
  ["solidity", `contract Token is ERC20 {\n    string public constant NAME = "Harvey Token";\n    constructor() ERC20("Harvey", "HVY") {\n        _mint(msg.sender, 1000000 * 10 ** decimals());\n    }\n}`],
  ["solidity", `function verifySignature(bytes32 hash, bytes memory signature) internal view returns (bool) {\n    address signer = ECDSA.recover(hash, signature);\n    return hasRole(SIGNER_ROLE, signer);\n}`],
  ["apex", `public with sharing class LoginController {\n    @AuraEnabled\n    public static String login(String username, String password) {\n        PageReference ref = Site.login(username, password, '/home');\n        return ref.getUrl();\n    }\n}`],
  ["apex", `@isTest\nprivate class AuthServiceTest {\n    @isTest static void testToken() {\n        Test.startTest();\n        String token = AuthService.generateToken('user@example.com');\n        System.assertNotEquals(null, token, 'Token should be generated');\n        Test.stopTest();\n    }\n}`],
  ["apex", `HttpRequest req = new HttpRequest();\nreq.setEndpoint('callout:Named_Credential/oauth/token');\nreq.setMethod('POST');\nreq.setHeader('Content-Type', 'application/x-www-form-urlencoded');`],
  ["apex", `List<User> users = [SELECT Id, Name FROM User WHERE Username = :username LIMIT 1];\nif (users.isEmpty()) {\n    throw new AuthException('Unknown user');\n}`],
];

// GitLab #2330, 383-S3-1: a generated grid of credential-named values. Each case is one
// code fragment holding a made-up value tied to a credential name, followed by an ordinary neighbouring statement:
// names (six per language, in its case style) x value shapes (one literal, concatenation over lines, a wrapped call
// default, `||` / `??` / ternary / elvis defaults, templates and interpolation, triple-quoted, raw and verbatim strings,
// a number) x layouts (same line, value on the next line, keyless start, property, argument, function or getter body,
// class member, comment) x ten formats of six language families.
interface GridCase {
  id: string; format: string; fragment: string; value: string; neighbourKept: boolean;
  /** The copy starts inside an interpolation: its quote is withheld. */
  inside: boolean;
  /** GitLab #2400: what a file holds before and after the copy where the copy is not a whole file (a keyless start, a start inside a string). */
  above: string; below: string;
}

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
  // GitLab #2401: dart, solidity and apex, each in the shapes its language writes.
  cLike({
    format: "dart", names: camel,
    shapes: {
      single: (v) => `'${v}'`,
      double: (v) => `"${v}"`,
      concat: (v) => `'pre-'\n    '${v}'\n    '-post'`,
      wrappedCall: (v) => `env('STAGE_VALUE',\n    '${v}')`,
      orDefault: (v) => `Platform.environment['STAGE_VALUE']\n    ?? '${v}'`,
      ternary: (v) => `isProd ? load()\n    : '${v}'`,
      interpolated: (v) => `'v-\${stage}-${v}'`,
      triple: (v) => `'''\n${v}\n'''`,
      raw: (v) => `r'\\d+${v}'`,
      rawTriple: (v) => `r"""\n\\${v}\n"""`,
    },
    variable: (name, expr) => `final String ${name} = ${expr};`,
    wrapped: (name, expr) => `final String ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `final settings = {\n  'region': stage,\n  '${name}':\n      ${expr},\n};`,
    argument: (name, expr) => `void connect(String host, {String ${name} = ${expr}}) {\n  open(host);\n}`,
    body: (name, expr) => `String get ${name} {\n  final stage = load();\n  return ${expr};\n}`,
    field: (name, expr) => `class ${name[0]!.toUpperCase()}${name.slice(1)}Holder {\n  static const String value = ${expr};\n}`,
  }),
  cLike({
    format: "solidity", names: camel,
    shapes: {
      single: (v) => `"${v}"`,
      single_quoted: (v) => `'${v}'`,
      concat: (v) => `string.concat("pre-",\n    "${v}")`,
      wrappedCall: (v) => `env("STAGE_VALUE",\n    "${v}")`,
      ternary: (v) => `isProd ? load()\n    : "${v}"`,
      unicode: (v) => `unicode"${v}"`,
      hex: (v) => `hex"${v}"`,
    },
    variable: (name, expr) => `string public constant ${name} = ${expr};`,
    wrapped: (name, expr) => `string public constant ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `settings[stage] = Settings({\n    region: stage,\n    ${name}:\n        ${expr}\n});`,
    argument: (name, expr) => `client.configure(${name},\n    ${expr});`,
    body: (name, expr) => `function ${name}() public view returns (string memory) {\n    string memory stage = load();\n    return ${expr};\n}`,
    field: (name, expr) => `contract ${name[0]!.toUpperCase()}${name.slice(1)}Holder {\n    string constant VALUE = ${expr};\n}`,
  }),
  cLike({
    format: "apex", names: camel,
    shapes: {
      single: (v) => `'${v}'`,
      concat: (v) => `'pre-' +\n    '${v}' +\n    '-post'`,
      wrappedCall: (v) => `env.getOrDefault('STAGE_VALUE',\n    '${v}')`,
      ternary: (v) => `isProd ? load()\n    : '${v}'`,
      formatted: (v) => `String.format('v-{0}-${v}', new List<String>{ stage })`,
    },
    variable: (name, expr) => `private static final String ${name} = ${expr};`,
    wrapped: (name, expr) => `private static final String ${name} =\n    ${expr};`,
    keyless: (expr) => `= ${expr};`,
    property: (name, expr) => `settings.put('${name}',\n    ${expr});`,
    argument: (name, expr) => `client.configure(${name}, ${expr});`,
    body: (name, expr) => `public String get${name[0]!.toUpperCase()}${name.slice(1)}() {\n  String stage = load();\n  return ${expr};\n}`,
    field: (name, expr) => `public class ${name[0]!.toUpperCase()}${name.slice(1)}Holder {\n  static final String VALUE = ${expr};\n}`,
  }),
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
  csharp: ['\n""";', 'var tail = $"""'], dart: ["'''", "var tail = '''"],
};
// GitLab #2400, the same copies in their files: how the string each starts inside opens above it (up to the token that
// differs), and how the string it ends inside closes below it.
const INTERPOLATION_HEADS: Record<string, string> = { ")": "f(a", "]": "a[i", ".base": "a", host: "", "+ host": "a " };
const AROUND_A_STRING: Record<string, [string, string]> = {
  typescript: ["const hook = `https://x.example/${", "`;\n"], tsx: ["const hook = `https://x.example/${", "`;\n"], python: ['hook = f"""https://x.example/{', '"""\n'],
  kotlin: ['val hook = """https://x.example/${', '"""\n'], csharp: ['var hook = $"""\nhttps://x.example/{', '\n""";\n'],
  dart: ["var hook = '''https://x.example/${", "'''\n"],
};

/** Every case of the grid: names x value shapes x layouts, per language. Each value is made up and unique to its case. */
function gridCases(): GridCase[] {
  const cases: GridCase[] = [];
  let serial = 0;
  for (const lang of LANGS) {
    const add = (label: string, body: string, value: string, neighbourKept = lang.neighbourKept, above = ""): void => {
      cases.push({ id: `${lang.format}/${label}`, format: lang.format, fragment: `${body}\n${lang.neighbour}`, value, neighbourKept, inside: false, above, below: "\n" });
    };
    for (const name of lang.names) {
      const shapes: Array<[string, (v: string) => string]> = [...Object.entries(lang.shapes), ["number", () => lang.number]];
      for (const [shape, make] of shapes) {
        const value = shape === "number" ? lang.number : `Zq${(serial++).toString(36)}x7Lm2Pv9`;
        const expr = make(value);
        add(`${name}/${shape}/same-line`, lang.variable(name, expr), value);
        add(`${name}/${shape}/next-line`, lang.wrapped(name, expr), value);
        // In its file the keyless copy follows the declaration's name: `variable` ends with `keyless` in every language.
        add(`${name}/${shape}/keyless`, lang.keyless(expr), value, lang.neighbourKept, lang.variable(name, expr).slice(0, -lang.keyless(expr).length));
        add(`${name}/${shape}/property`, lang.property(name, expr), value);
        add(`${name}/${shape}/argument`, lang.argument(name, expr), value);
        add(`${name}/${shape}/body`, lang.body(name, expr), value);
        add(`${name}/${shape}/field`, lang.field(name, expr), value);
      }
      // GitLab #2431: a Python decorator that names a credential owns the function or class below it, as a Java annotation does.
      if (lang.format === "python") {
        for (const [shape, make] of Object.entries(lang.shapes)) {
          const value = `Zq${(serial++).toString(36)}x7Lm2Pv9`;
          const expr = make(value);
          const suite = `    stage = load()\n    return ${expr}`;
          add(`${name}/${shape}/decorated-function`, `@${name}\ndef load():\n${suite}`, value);
          add(`${name}/${shape}/decorated-stacked`, `@route("/load")\n@${name}\n@cache\ndef load():\n${suite}`, value);
          add(`${name}/${shape}/decorated-class`, `@${name}\nclass Loader:\n    stage = load()\n    value = ${expr}`, value);
          add(`${name}/${shape}/decorated-lines`, `@with_${name}(\n    scope="s",\n)\nasync def load():\n${suite}`, value);
        }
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
          const [opens, closes] = AROUND_A_STRING[lang.format]!;
          cases.push({ id: `${lang.format}/${name}/inside-interpolation/${start}`, format: lang.format, fragment: `${start}}/hook?${name}=${value}${strings[0]}\n${lang.neighbour}\n${strings[1]}\n  tail text`, value, neighbourKept: false, inside: true, above: `${opens}${INTERPOLATION_HEADS[start]}`, below: closes });
        }
      }
    }
  }
  return cases;
}

const SLASH_FORMAT = "The cloned text is not quoted (format: typescript): this is JavaScript-family source code, in which a `/` starts either a division or a regular expression, and without the lines above the copy this report has no sure way to tell strings from code in it, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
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

  // MEASURED 2026-11-30 on main 87cc2849a: the 240-character cut landed inside the only placeholder of a preview, which
  // then ended `pwd = [RED…` and carried no note. A placeholder is kept whole, at every place the cut can land in it.
  it("keeps whole a placeholder that the cut of the preview lands in, and still says what it stands for", () => {
    for (let before = 231; before <= 242; before++) {
      const lead = `${"filler_call()\n".repeat(16)}${"x".repeat(before - 231)}\npwd = `;
      expect(lead.length).toBe(before);
      const evidence = findingOf("python", `${lead}"${V}"\nlast = 1\n`);
      expect(evidence).not.toContain(V);
      // The placeholder starts inside the first 240 characters: shown whole, then the cut, then the note.
      if (before < 240) expect([before, evidence.endsWith(` / pwd = [REDACTED]… ${NOTE_NAMED}`)]).toEqual([before, true]);
      // It starts at the cut or after it: none of it is shown, and no note is owed.
      else expect([before, evidence.includes("[") || evidence.includes("Hidden as"), evidence.endsWith("…")]).toEqual([before, false, true]);
    }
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
  // by design; the other 14 (python, go, java, csharp) all keep a preview, 4 of them with no placeholder, and so do the
  // 16 that GitLab #2401 added (dart, solidity, apex: 24 in all, asserted below). Before the
  // JavaScript family was withheld all 48 kept a preview (23 with no placeholder); at b06df5c2 (the line rule) 17 (14).
  it("keeps a preview for every corpus fragment outside the JavaScript family, and withholds that family by format", () => {
    expect(AUTH_FLOW_CORPUS.length).toBe(60);
    const family = AUTH_FLOW_CORPUS.filter(([format]) => KEPT_FOR_2400.has(format));
    const code = AUTH_FLOW_CORPUS.filter(([format]) => !KEPT_FOR_2400.has(format));
    expect([family.length, code.length]).toEqual([34, 26]);
    for (const [format, fragment] of family) expect(findingOf(format, fragment)).toBe(format === "typescript" ? SLASH_FORMAT : MARKUP_FORMAT.replace("tsx", format));
    const quoted = code.map(([format, fragment]) => evidenceOf(format, fragment));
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
    for (const format of ["ruby", "php", "swift", "scala", "flow", "n4js", "objectivec", "perl", "lua", "elixir", "haskell", "vue", "bash"]) {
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
  it("reads eighteen jscpd formats as code and nothing else", () => {
    const read = ["javascript", "jsx", "typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "c", "cpp", "c-header", "cpp-header", "clojure", "dart", "solidity", "apex"];
    for (const format of read) expect(quoteCodeClone(`const label = 1;`, format)).toBeDefined();
    // Quoted at b06df5c2, removed here: their literals or statements are not delimited by anything this lexer reads.
    for (const format of ["ruby", "perl", "lua", "elixir", "erlang", "haskell", "scala", "swift", "groovy", "flow", "n4js", "r", "nim", "zig", "coffeescript", "fsharp", "vbnet", "ocaml", "julia", "crystal", "objectivec", "yaml", "json", "markup", "sql", "toString", "constructor", "", undefined]) {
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

  it("covers thirteen formats of seven families and several thousand cases", () => {
    expect(formats).toEqual(["typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "clojure", "dart", "solidity", "apex", "cpp"]);
    expect(cases.filter((row) => !row.inside).length).toBe(4680);
    // GitLab #2431: 6 names x 9 Python value shapes x 4 decorator layouts.
    expect(cases.filter((row) => row.id.includes("/decorated-")).length).toBe(216);
    // Six formats interpolate strings that run over lines: 6 names x 5 ways into the interpolation each.
    expect(cases.filter((row) => row.inside).length).toBe(180);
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
    // GitLab #2401: the string and comment openers of the four formats added.
    ["dart", "'"], ["dart", '"'], ["dart", "'''"], ["dart", '"""'], ["dart", "r'"], ["dart", "r'''"], ["dart", "'${"], ["dart", "${"], ["dart", "$"], ["dart", "/*"], ["dart", "/* /*"], ["dart", "*/"], ["dart", "//"],
    ["dart", "x\n", "'''"], ["dart", "${x} ", "'''"], ["dart", "x ", "/* /* "], ["dart", "x ", "r'''"],
    ["solidity", '"'], ["solidity", "'"], ["solidity", 'hex"'], ["solidity", 'unicode"'], ["solidity", "/*"], ["solidity", "///"], ["solidity", "x ", "/** "],
    ["apex", "'"], ["apex", "/*"], ["apex", "@"], ["apex", "[SELECT Id FROM A WHERE B = ''];"], ["apex", "x ", "'"],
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

// ---- GitLab #2400: the two files a clone names ----------------------------------------------------------------------
// The copied text alone does not show what is around it: the name that owns a value can sit above the copy or in the
// other copy's file, markup text can come with none of its tags, and a copy can start inside a string. These rows give
// jscpdToFindings the clone's two files, as quality-scan does, and read the finding. src/quality-scan.test.ts runs the
// same shapes through real jscpd. Every value is made up.
const NOTE_IN_FILES = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential (statements are read whole from the files this text is copied in, so the name can be outside the quoted lines or in another copy).)";
const NOTE_PARTIAL = "(Hidden as [REDACTED] in this quote: the part of a string or comment that the copy starts or ends partway through.)";
const NOTE_IN_FILES_AND_PARTIAL = `${NOTE_IN_FILES.slice(0, -2)}; and the part of a string or comment that the copy starts or ends partway through.)`;
const notQuoted = (format: string, why: string): string => `The cloned text is not quoted (format: ${format}): ${why}, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).`;
const TOO_LARGE = "a file this clone is in is over 1,000,000 bytes, the most this report reads of one file to tell a copy's strings from its code, so the check that hides credential values was not run on this copy";
const FILE_UNREAD = "this report did not tell strings and comments from code in a file this clone is in when it read that file from its start (a string or comment there does not close, or is written in a form this report does not read), so the check that hides credential values had no sure way to tell this copy's strings from its code";
const FILE_UNPAIRED = "this report did not find the brackets in a file this clone is in to pair up when it read that file from its start to its end, so the check that hides credential values had no sure way to tell where the statements around this copy begin and end";
const FILE_SYNTAX = "this report did not read a file this clone is in as JavaScript or TypeScript from its start to its end (the file has a syntax error, is nested too deeply, or uses a form this report does not read), so the check that hides credential values had no sure way to tell this copy's strings and markup text from its code";
const PARTIAL_LITERAL = "read from the start of its file, this copy starts or ends partway through a string or comment, and this report reads such a string as one piece, any code inside it included, so the check that hides credential values had no sure way to tell strings from code in the part that was copied";
const COPIES_UNMATCHED = "read from the start of their files, the two copies do not begin with the same code, so the check that hides credential values had no sure way to apply what the second file shows around its copy";
// The two sentences a clone gets only when the copied text is judged alone (the files are not read).
const UNCERTAIN_START = /the copy closes a brace that it does not open and later holds a multi-line string|the copy starts at a point where a multi-line string from above it could end/;

type Around = readonly [above: string, below?: string];
type Duplicate = Parameters<typeof jscpdToFindings>[0]["duplicates"][number];
interface Placed { duplicate: Duplicate; files: Map<string, string> }
/** The 1-based line and column of an offset, as jscpd reports where a copy starts. */
const placeOf = (text: string, at: number): { line: number; column: number } => {
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  return { line: text.slice(0, lineStart).split("\n").length, column: at - lineStart + 1 };
};
const NOTE_PATH = "(Hidden as [REDACTED] in this quote: each string, number and comment, because the path of a file this clone is in names a credential.)";
const NOTE_PATH_SHARED = "(Hidden as [REDACTED] in this quote: each string, number and comment, because this clone shares copied lines, directly or through other clones, with a clone in a file whose path names a credential.)";
/**
 * One clone of `copy` between two files, each `above + copy + below`. The second file may hold its own text for the
 * copy. The files are `src/a` and `lib/b` unless `names` says otherwise: neither path names a credential.
 */
function cloneIn(format: string, extension: string, copy: string, first: Around, second: Around = first, secondCopy = copy, names: readonly [string, string] = [`src/a.${extension}`, `lib/b.${extension}`]): Placed {
  const texts = [`${first[0]}${copy}${first[1] ?? "\n"}`, `${second[0]}${secondCopy}${second[1] ?? "\n"}`] as const;
  const ref = (side: 0 | 1, above: string, held: string) => ({ name: names[side], start: placeOf(texts[side], above.length).line, end: placeOf(texts[side], above.length + held.length).line, startLoc: placeOf(texts[side], above.length) });
  return { duplicate: { format, lines: 12, tokens: 90, fragment: copy, firstFile: ref(0, first[0], copy), secondFile: ref(1, second[0], secondCopy) }, files: new Map([[names[0], texts[0]], [names[1], texts[1]]]) };
}
// The report lists the files its clones name as the files jscpd compared (#2509: the search for a parted rest reads that list).
const reportOf = (duplicates: Duplicate[]): Parameters<typeof jscpdToFindings>[0] => {
  const formats: Record<string, { sources: Record<string, object> }> = {};
  for (const dup of duplicates) for (const ref of [dup.firstFile, dup.secondFile]) (formats[dup.format] ??= { sources: {} }).sources[ref.name] = {};
  return { statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 }, formats }, duplicates };
};
const reading = (files: ReadonlyMap<string, string>): CloneSource => (name) => (files.has(name) ? { text: files.get(name)! } : undefined);
const evidenceIn = ({ duplicate, files }: Placed): string => jscpdToFindings(reportOf([duplicate]), reading(files))[0]!.evidence;
const evidenceAlone = ({ duplicate }: Placed): string => jscpdToFindings(reportOf([duplicate]))[0]!.evidence;
const asWritten = (copy: string): string => copy.replace(/\n/g, " / ");

describe("(h) a name above the copy owns the values below it (GitLab #2400)", () => {
  const cBody = `log(stage);\n    return "${V}";\n}\nconst char* k = "KEPT";`;
  // [what the copy is, format, extension, the lines above it under a credential's name, the same lines under an ordinary name, the copy]
  const OWNERS: Array<[string, string, string, string, string, string]> = [
    ["a function body", "typescript", "ts", `export function getSigningKey(): string {\n  `, `export function getLabel(): string {\n  `, `log(stage);\n  return "${V}";\n}\nconst k = "KEPT";`],
    ["an arrow function body", "typescript", "ts", `export const getSigningKey = () => {\n  `, `export const getLabel = () => {\n  `, `log(stage);\n  return "${V}";\n};\nconst k = "KEPT";`],
    ["a class body", "typescript", "ts", `class Secrets {\n  `, `class Labels {\n  `, `foo() {}\n  webhook = "${V}";\n}\nconst k = "KEPT";`],
    ["an object body from a member key", "typescript", "ts", `const secrets = {\n  `, `const labels = {\n  `, `stripe: "${V}",\n  github: "${V}2",\n};\nconst k = "KEPT";`],
    ["a method of a credential-named class", "typescript", "ts", `class TokenStore {\n  load() {\n    `, `class LabelStore {\n  load() {\n    `, `log(stage);\n    return "${V}";\n  }\n}\nconst k = "KEPT";`],
    ["a call's arguments", "typescript", "ts", `setPassword(\n  `, `setLabel(\n  `, `stage,\n  "${V}",\n);\nconst k = "KEPT";`],
    ["a statement under a comment that names a credential", "typescript", "ts", `// the production api key\nconst x =\n  `, `// the production label\nconst x =\n  `, `"${V}";\nconst k = "KEPT";`],
    ["a function body with no semicolons", "typescript", "ts", `export function getSigningKey() {\n  `, `export function getLabel() {\n  `, `log(stage)\n  return "${V}"\n}\nconst k = "KEPT"`],
    ["a component's body", "tsx", "tsx", `export function PasswordHint() {\n  `, `export function Hint() {\n  `, `const text = "${V}";\n  return <p>{text}</p>;\n}\nconst k = "KEPT";`],
    ["a function body", "javascript", "js", `function getSigningKey() {\n  `, `function getLabel() {\n  `, `log(stage);\n  return '${V}';\n}\nconst k = 'KEPT';`],
    ["a function body", "jsx", "jsx", `function getSigningKey() {\n  `, `function getLabel() {\n  `, `log(stage);\n  return <b>{'${V}'}</b>;\n}\nconst k = 'KEPT';`],
    ["a function body", "python", "py", `def get_signing_key():\n    `, `def get_label():\n    `, `log(stage)\n    return "${V}"\n\nk = "KEPT"`],
    ["a class body", "python", "py", `class Credentials:\n    `, `class Labels:\n    `, `stage = load()\n    stripe = "${V}"\n\nk = "KEPT"`],
    // The acceptance verifier's row on GitLab #2330 (pyStartsInDict): judged alone, the first member is hidden and the second prints.
    ["a dict body from its first key", "python", "py", `SECRETS = {\n    `, `LABELS = {\n    `, `"stripe": "${V}",\n    "github": "${V}2",\n}\nk = "KEPT"`],
    ["a method body", "java", "java", `class A {\n  String getSigningKey() {\n    `, `class A {\n  String getLabel() {\n    `, `log(stage);\n    return "${V}";\n  }\n  String k = "KEPT";\n}`],
    ["a class body", "java", "java", `class Secrets {\n  `, `class Labels {\n  `, `static final String STAGE = load();\n  static final String WEBHOOK = "${V}";\n}\nclass K { String k = "KEPT"; }`],
    ["a function body", "go", "go", `func signingKey() string {\n\t`, `func label() string {\n\t`, `log(stage)\n\treturn "${V}"\n}\n\nvar k = "KEPT"`],
    ["a map body from its first key", "go", "go", `var secrets = map[string]string{\n\t`, `var labels = map[string]string{\n\t`, `"stripe": "${V}",\n\t"github": "${V}2",\n}\n\nvar k = "KEPT"`],
    ["a function body", "kotlin", "kt", `fun signingKey(): String {\n    `, `fun label(): String {\n    `, `log(stage)\n    return "${V}"\n}\n\nval k = "KEPT"`],
    ["a method body", "csharp", "cs", `class A\n{\n    string GetSigningKey()\n    {\n        `, `class A\n{\n    string GetLabel()\n    {\n        `, `Log(stage);\n        return "${V}";\n    }\n    string k = "KEPT";\n}`],
    ["a function body", "rust", "rs", `fn signing_key() -> &'static str {\n    `, `fn label() -> &'static str {\n    `, `log(stage);\n    "${V}"\n}\nconst K: &str = "KEPT";`],
    ["a function body", "cpp", "cpp", `const char* get_signing_key() {\n    `, `const char* get_label() {\n    `, cBody],
    ["a function body", "c", "c", `const char* get_signing_key() {\n    `, `const char* get_label() {\n    `, cBody],
    ["a function body in a header", "c-header", "h", `const char* get_signing_key() {\n    `, `const char* get_label() {\n    `, cBody],
    ["a function body in a header", "cpp-header", "hpp", `const char* get_signing_key() {\n    `, `const char* get_label() {\n    `, cBody],
    ["a form's body", "clojure", "clj", `(defn signing-key []\n  (let [stage (load-stage)]\n    `, `(defn label []\n  (let [stage (load-stage)]\n    `, `(log stage)\n    "${V}"))\n(def k "KEPT")`],
  ];
  it.each(OWNERS)("%s (%s): hidden when either file names a credential above it, quoted as written when neither does", (_label, format, extension, named, plain, copy) => {
    for (const [first, second] of [[named, named], [named, plain], [plain, named]] as const) {
      const evidence = evidenceIn(cloneIn(format, extension, copy, [first], [second]));
      expect(evidence).not.toMatch(WITHHELD);
      expect(evidence).not.toContain(V);
      expect(evidence).toContain("KEPT");
      expect(evidence.endsWith(NOTE_IN_FILES)).toBe(true);
    }
    // The control: with the same lines under an ordinary name in both files, nothing is hidden. The name is what hides.
    expect(evidenceIn(cloneIn(format, extension, copy, [plain]))).toBe(asWritten(copy));
  });

  // GitLab #2430 (operator ruling 2026-12-01): the control above, moved to a file whose path names a credential. No
  // statement names one, and every string and number is hidden all the same, in each format, from either file's path
  // and whether or not the files are read. src/a and lib/b, the control's own paths, are the ordinary-path direction.
  it.each(OWNERS)("%s (%s): under ordinary names, every literal is hidden when either file's path names a credential", (_label, format, extension, _named, plain, copy) => {
    const secrets = `config/secrets.${extension}`, ordinary = `src/components/form.${extension}`;
    for (const names of [[secrets, `lib/secrets.${extension}`], [secrets, ordinary], [ordinary, secrets]] as const) {
      const placed = cloneIn(format, extension, copy, [plain], [plain], copy, names);
      const evidence = evidenceIn(placed);
      expect(evidence).not.toMatch(WITHHELD);
      for (const hidden of [V, "KEPT"]) expect(evidence).not.toContain(hidden);
      expect(evidence.endsWith(NOTE_PATH)).toBe(true);
      // Judged alone, the JavaScript family quotes no text, as before; every other format is hidden the same way.
      const alone = evidenceAlone(placed);
      if (KEPT_FOR_2400.has(format)) expect(alone).toBe(format === "typescript" ? SLASH_FORMAT : MARKUP_FORMAT.replace("tsx", format));
      else {
        for (const hidden of [V, "KEPT"]) expect(alone).not.toContain(hidden);
        expect(alone.endsWith(NOTE_PATH)).toBe(true);
      }
    }
    expect(evidenceIn(cloneIn(format, extension, copy, [plain], [plain], copy, [ordinary, `src/components/panel.${extension}`]))).toBe(asWritten(copy));
  });

  // In a JavaScript-family file a statement ends where TypeScript's parser says it does, with or without a semicolon,
  // and nowhere else. A line end after `}` is not taken for one, as it is when the copied text is judged alone.
  it("ends a JavaScript-family statement where the parser ends it", () => {
    const whole = (copy: string): string => evidenceIn(cloneIn("typescript", "ts", copy, [""]));
    // No semicolons: three statements, and the one that names a credential holds no literal.
    expect(whole(`const label = "KEPT"\nconst password = load()\nconst other = "KEPT2"`)).toBe(`const label = "KEPT" / const password = load() / const other = "KEPT2"`);
    expect(whole(`class Settings {\n  region = "KEPT"\n  apiKey = "${V}"\n  zone = "KEPT2"\n}`)).toBe(`class Settings { /   region = "KEPT" /   apiKey = [REDACTED] /   zone = "KEPT2" / } ${NOTE_IN_FILES}`);
    expect(whole(`interface Settings {\n  region: "KEPT"\n  apiKey: "${V}"\n}`)).toBe(`interface Settings { /   region: "KEPT" /   apiKey: [REDACTED] / } ${NOTE_IN_FILES}`);
    // One declaration over a line end that follows `}`: the class's name still owns its body.
    expect(whole(`class SecretHolder<T extends {}>\n  implements Base {\n  value = "${V}"\n}\nconst k = "KEPT"`)).toBe(`class SecretHolder<T extends {}> /   implements Base { /   value = [REDACTED] / } / const k = "KEPT" ${NOTE_IN_FILES}`);
    // A comment on a statement's own line trails it; one on a line of its own leads the next.
    expect(whole(`const a = "${V}" // the api key\nconst k = "KEPT"`)).toBe(`const a = [REDACTED] [REDACTED] / const k = "KEPT" ${NOTE_IN_FILES}`);
    expect(whole(`const a = "KEPT"\n// the api key\nconst b = "${V}"`)).toBe(`const a = "KEPT" / [REDACTED] / const b = [REDACTED] ${NOTE_IN_FILES}`);
  });

  it("reads past a byte-order mark at the start of a file", () => {
    // Built here, not written out: a literal mark in this file is irregular whitespace to the linter.
    const BOM = String.fromCharCode(0xfeff);
    const body = `log(stage)\n    return "${V}"\n\nk = "KEPT"`;
    expect(evidenceIn(cloneIn("python", "py", body, [`${BOM}def get_signing_key():\n    `], [`${BOM}def get_label():\n    `]))).toBe(`log(stage) /     return [REDACTED] /  / k = "KEPT" ${NOTE_IN_FILES}`);
    const script = `log(stage);\n  return "${V}";\n}\nconst k = "KEPT";`;
    expect(evidenceIn(cloneIn("typescript", "ts", script, [`${BOM}function getSigningKey() {\n  `], [`${BOM}function getLabel() {\n  `]))).toBe(`log(stage); /   return [REDACTED]; / } / const k = "KEPT"; ${NOTE_IN_FILES}`);
  });

  // What the same clones got before the files were read, and still get when they are not readable: the JavaScript family
  // quotes no text, and every other row but one prints the value (the Clojure copy starts inside a form, so its
  // literals are hidden with the opening statement).
  it("judged alone, the same copies print the value, in whole or in part, or quote no text", () => {
    const alone = OWNERS.map(([label, format, extension, named, , copy]) => [`${format}: ${label}`, format, evidenceAlone(cloneIn(format, extension, copy, [named]))] as const);
    for (const [, format, evidence] of alone.filter(([, format]) => KEPT_FOR_2400.has(format))) expect(evidence).toBe(format === "typescript" ? SLASH_FORMAT : MARKUP_FORMAT.replace("tsx", format));
    const others = alone.filter(([, format]) => !KEPT_FOR_2400.has(format));
    expect(others.filter(([, , evidence]) => !evidence.includes(V)).map(([label]) => label)).toEqual(["clojure: a form's body"]);
    expect(others.length).toBe(15);
  });
});

describe("(i) markup text with none of its element's tags in the copy (GitLab #2400)", () => {
  const TEXT = `Billing reference\n        {show}\n        ${V} more text`;
  const HIDDEN = `[REDACTED] /         {show} /         [REDACTED] ${NOTE_IN_FILES}`;
  // [what names the credential, above and below the copy with the name, above and below without it]
  const TREES: Array<[string, Around, Around]> = [
    ["the element's own tag", [`export const panel = (\n  <Panel>\n    <TokenBox>\n        `, `\n    </TokenBox>\n  </Panel>\n);\n`], [`export const panel = (\n  <Panel>\n    <Box>\n        `, `\n    </Box>\n  </Panel>\n);\n`]],
    ["an ancestor's tag", [`export const panel = (\n  <ApiKeyPanel>\n    <p>\n        `, `\n    </p>\n  </ApiKeyPanel>\n);\n`], [`export const panel = (\n  <Panel>\n    <p>\n        `, `\n    </p>\n  </Panel>\n);\n`]],
    ["an attribute of an ancestor", [`export const panel = (\n  <Panel kind="secret">\n    <p>\n        `, `\n    </p>\n  </Panel>\n);\n`], [`export const panel = (\n  <Panel kind="plain">\n    <p>\n        `, `\n    </p>\n  </Panel>\n);\n`]],
    ["a label beside it", [`export const panel = (\n  <Panel>\n    <label>Password</label>\n    <p>\n        `, `\n    </p>\n  </Panel>\n);\n`], [`export const panel = (\n  <Panel>\n    <label>Name</label>\n    <p>\n        `, `\n    </p>\n  </Panel>\n);\n`]],
    ["the function that returns the markup", [`export function PasswordPanel() {\n  return (\n    <p>\n        `, `\n    </p>\n  );\n}\n`], [`export function NamePanel() {\n  return (\n    <p>\n        `, `\n    </p>\n  );\n}\n`]],
  ];
  const MARKUP_FORMATS = [["tsx", "tsx"], ["jsx", "jsx"], ["javascript", "js"]] as const;
  it.each(TREES)("hides the text when %s names a credential, in either file, and quotes it as written when nothing does", (_label, named, plain) => {
    for (const [format, extension] of MARKUP_FORMATS) {
      expect(evidenceIn(cloneIn(format, extension, TEXT, named))).toBe(HIDDEN);
      expect(evidenceIn(cloneIn(format, extension, TEXT, plain, named))).toBe(HIDDEN);
      expect(evidenceIn(cloneIn(format, extension, TEXT, plain))).toBe(asWritten(TEXT));
      // Without its files a copy in these formats quotes no text, as before.
      expect(evidenceAlone(cloneIn(format, extension, TEXT, named))).toBe(MARKUP_FORMAT.replace("tsx", format));
    }
  });

  // 404-R1-1 and 404-S1-1: a credential's name inside a `{}` container. MEASURED at ee473a208 through real jscpd:
  // `<Input type={"password"} defaultValue="…" />` printed the value beside `type={[REDACTED]}`, and
  // `<input name={FIELD_PASSWORD} defaultValue="…" />` printed it beside the name. The statement walk reads a container
  // as a block, and a name in a block named nothing outside it. A tree is now judged whole.
  // [the shape, the part of the tree that carries the name, the part that carries the value, a credential's name, an ordinary one]
  const CONTAINERS: Array<[string, (name: string) => string, string, string, string]> = [
    ['a string in an attribute\'s container, type={"password"}', (name) => `<Input type={"${name}"} `, `defaultValue="${V}" />\n`, "password", "text"],
    ["a constant in an attribute's container, name={FIELD_PASSWORD}", (name) => `<input name={${name}} `, `defaultValue="${V}" />\n`, "FIELD_PASSWORD", "FIELD_REGION"],
    ['a call in an attribute\'s container, label={t("api_key")}, beside another attribute', (name) => `<Field label={t("${name}")} `, `placeholder="${V}" />\n`, "api_key", "region"],
    ['a call in an attribute\'s container, label={t("api_key")}, over the element\'s text', (name) => `<Row label={t("${name}")}>`, `${V}</Row>\n`, "api_key", "region"],
    ["a spread, {...passwordProps}", (name) => `<Field {...${name}} `, `value="${V}" />\n`, "passwordProps", "regionProps"],
    ["a child container in the element beside it, {labels.apiKey}", (name) => `<dt>{labels.${name}}</dt>\n    `, `<dd>${V}</dd>\n`, "apiKey", "region"],
    ['a child container before the text, {t("apiKey")}: value', (name) => `<p>\n      {t("${name}")}`, `: ${V}\n    </p>\n`, "apiKey", "region"],
    ["a word in a child container, {passwordLabel} value", (name) => `<p>{${name}} `, `${V}</p>\n`, "passwordLabel", "regionLabel"],
    ["an element in a child container, {show && <b>API key:</b>} value", (name) => `<p>{show && <b>${name}:</b>} `, `${V}</p>\n`, "API key", "Region"],
    ['a condition in a child container, {apiKey ? "set" : "unset"} value', (name) => `<p>{${name} ? "set" : "unset"} `, `${V}</p>\n`, "apiKey", "region"],
    ["a name in one container and the value in another", (name) => `<Field name={${name}} `, `value={"${V}"} />\n`, "PASSWORD", "REGION"],
    ["an attribute of an element in a child container", (name) => `<div>{show && <Label text="${name}" />}`, `<span>${V}</span></div>\n`, "API token", "Region"],
    ["a name deep in a function in a child container", (name) => `<ul>{rows.map((r) => { const ${name} = r.value; return <li key={r.id}>{r.name}</li>; })}`, `<li>${V}</li></ul>\n`, "token", "label"],
    ['a string in the container of an ancestor\'s attribute, kind={"secret"}', (name) => `<Group kind={"${name}"}>\n      `, `<span>${V}</span>\n    </Group>\n`, "secret", "plain"],
    ["a comment in a child container", (name) => `{/* the ${name} */}\n    `, `<code>${V}</code>\n`, "api key", "region"],
  ];
  const FORM = `export const panel = (\n  <form>\n    `;
  // The tree ends inside the copy, and one more statement follows it.
  const AFTER = `  </form>\n);\nexport const k = "KEPT";`;
  const hiddenInTree = (evidence: string): void => {
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    // The tree is hidden whole, and the statement after it is not part of it.
    expect(evidence).toContain(`export const k = "KEPT";`);
    expect(evidence.endsWith(NOTE_IN_FILES)).toBe(true);
  };
  it.each(CONTAINERS)("hides every value of a tree that names a credential in %s, and quotes it as written under an ordinary name", (_label, lead, value, name, ordinary) => {
    for (const [format, extension] of MARKUP_FORMATS) {
      // The name inside the copy: both copies hold it.
      hiddenInTree(evidenceIn(cloneIn(format, extension, `${lead(name)}${value}${AFTER}`, [FORM])));
      expect(evidenceIn(cloneIn(format, extension, `${lead(ordinary)}${value}${AFTER}`, [FORM]))).toBe(asWritten(`${lead(ordinary)}${value}${AFTER}`));
      // The name above the copy, in the same tree, in both files or in either one.
      const named: Around = [`${FORM}${lead(name)}`], plain: Around = [`${FORM}${lead(ordinary)}`];
      for (const [first, second] of [[named, named], [named, plain], [plain, named]] as const) hiddenInTree(evidenceIn(cloneIn(format, extension, `${value}${AFTER}`, first, second)));
      expect(evidenceIn(cloneIn(format, extension, `${value}${AFTER}`, plain))).toBe(asWritten(`${value}${AFTER}`));
    }
  });

  it("judges a tree whole: a name below the copy, and a value beside the tree in the statement that holds it", () => {
    for (const [format, extension] of MARKUP_FORMATS) {
      // The container that names the credential comes after the copy, in the same tree.
      const below = (name: string): Around => [FORM, `\n    <dt>{labels.${name}}</dt>\n  </form>\n);\n`];
      expect(evidenceIn(cloneIn(format, extension, `<dd>${V}</dd>\n    <dd>KEPT</dd>`, below("apiKey")))).toBe(`<dd>[REDACTED]</dd> /     <dd>[REDACTED]</dd> ${NOTE_IN_FILES}`);
      expect(evidenceIn(cloneIn(format, extension, `<dd>${V}</dd>\n    <dd>KEPT</dd>`, below("region"), below("apiKey")))).toBe(`<dd>[REDACTED]</dd> /     <dd>[REDACTED]</dd> ${NOTE_IN_FILES}`);
      expect(evidenceIn(cloneIn(format, extension, `<dd>${V}</dd>\n    <dd>KEPT</dd>`, below("region")))).toBe(`<dd>${V}</dd> /     <dd>KEPT</dd>`);
      // A tree stands in its statement as one value: its name owns the string beside it, as a string's name would.
      const beside = (name: string): string => `export const row = [<Label text={t("${name}")} />, "${V}"];\nexport const k = "KEPT";`;
      expect(evidenceIn(cloneIn(format, extension, beside("apiKey"), [""]))).toBe(`export const row = [<Label text={t([REDACTED])} />, [REDACTED]]; / export const k = "KEPT"; ${NOTE_IN_FILES}`);
      expect(evidenceIn(cloneIn(format, extension, beside("region"), [""]))).toBe(asWritten(beside("region")));
      // As the value of an object's entry it labels the entries beside it (the rule for a string there).
      const entry = (name: string): string => `export const field = { label: <b>{t("${name}")}</b>, value: "${V}" };\nexport const k = "KEPT";`;
      expect(evidenceIn(cloneIn(format, extension, entry("apiKey"), [""]))).toBe(`export const field = { label: <b>{t([REDACTED])}</b>, value: [REDACTED] }; / export const k = "KEPT"; ${NOTE_IN_FILES}`);
      expect(evidenceIn(cloneIn(format, extension, entry("region"), [""]))).toBe(asWritten(entry("region")));
      // Where the rule stops: another tree, in another statement, is not named by this one (the residual GitLab #2330 accepted).
      const apart = `export const label = <b>{t("apiKey")}</b>;\nexport const other = <i>KEPT</i>;`;
      expect(evidenceIn(cloneIn(format, extension, apart, [""]))).toBe(`export const label = <b>{t([REDACTED])}</b>; / export const other = <i>KEPT</i>; ${NOTE_IN_FILES}`);
    }
  });

  it("reads the issue's own copy, and the inputs that printed a value in !383, as the markup they are", () => {
    const box: Around = [`export const hint = (\n  <Box>\n    `, `\n  </Box>\n);\n`];
    // GitLab #2400's second case: text and a container of one element, whose text names the credential itself.
    expect(evidenceIn(cloneIn("tsx", "tsx", `API key:\n    {show}\n    ${V} more text`, box))).toBe(`[REDACTED] /     {show} /     [REDACTED] ${NOTE_IN_FILES}`);
    // Ruling 5's two inputs. An apostrophe in markup text is text: nothing is read out of step, and nothing is withheld.
    expect(evidenceIn(cloneIn("tsx", "tsx", `don't share the token {mask('${V}')} if you can't`, box))).toBe(`[REDACTED] {mask([REDACTED])} [REDACTED] ${NOTE_IN_FILES}`);
    expect(evidenceIn(cloneIn("tsx", "tsx", `don't share it {mask('${V}')} if you can't`, box))).toBe(`don't share it {mask('${V}')} if you can't`);
    // A backtick in markup text, then code, with the copy ending inside a later template.
    const backtick = "Press the ` key</p>;\nconst signingKey = `" + V + "`;\nconst note = `tail: staging;";
    expect(evidenceIn(cloneIn("tsx", "tsx", backtick, ["export const hint = <p>", " more`;\n"]))).toBe(`Press the \` key</p>; / const signingKey = [REDACTED]; / const note = [REDACTED] ${NOTE_IN_FILES_AND_PARTIAL}`);
    // Whole elements in the copy.
    expect(evidenceIn(cloneIn("tsx", "tsx", `<p>Say "hi" {t("${V}")}</p>`, ["export const a = ", ";\n"]))).toBe(`<p>Say "hi" {t("${V}")}</p>`);
    expect(evidenceIn(cloneIn("tsx", "tsx", `<Input type="password" defaultValue="${V}" />`, ["export const a = ", ";\n"]))).toBe(`<Input type=[REDACTED] defaultValue=[REDACTED] /> ${NOTE_IN_FILES}`);
    // An attribute that follows a container on the next line is still the same element's.
    expect(evidenceIn(cloneIn("tsx", "tsx", `<Input type="password" onChange={handle}\n  defaultValue="${V}" />`, ["export const a = ", ";\n"]))).toBe(`<Input type=[REDACTED] onChange={handle} /   defaultValue=[REDACTED] /> ${NOTE_IN_FILES}`);
  });

  // 383-S8-1: the three inputs whose `/` the hand-written reading took the wrong way at aa35dd66a, each printing the
  // template that followed. In their files the parser reads them: the division divides, the regular expression is one
  // literal, and the template is hidden with the statement that names a credential.
  it("reads a `/` as the parser does, in the inputs that printed a value in !383's last round", () => {
    const tail = "\nconst f0 = 0;\nconst note = `see: docs, ${f0}`;";
    const quotedTail = " / const f0 = 0; / const note = `see: docs, ${f0}`;";
    for (const [format, extension] of [["typescript", "ts"], ["tsx", "tsx"], ["javascript", "js"]] as const) {
      const whole = (copy: string): string => evidenceIn(cloneIn(format, extension, copy, [""]));
      // A reserved-word property cut off from its `.` by a comment, then by a line end: a division follows either.
      expect(whole("const r = obj./* x */in / total; const signingKey = `/" + V + "`;" + tail)).toBe(`const r = obj./* x */in / total; const signingKey = [REDACTED];${quotedTail} ${NOTE_IN_FILES}`);
      expect(whole("const r = obj.\n  in / total; const signingKey = `/" + V + "`;" + tail)).toBe(`const r = obj. /   in / total; const signingKey = [REDACTED];${quotedTail} ${NOTE_IN_FILES}`);
      // A regular expression that opens the body of a `for await` loop, holding a backtick.
      expect(whole("async function scan(lines) {\n  for await (const l of lines) /`/.test(l) && n++;\n  const signingKey = `" + V + "`;\n  return signingKey;\n}"))
        .toBe("async function scan(lines) { /   for await (const l of lines) /`/.test(l) && n++; /   const signingKey = [REDACTED]; /   return signingKey; / } " + NOTE_IN_FILES);
    }
  });
});

describe("(j) where a copy starts and ends is what its file shows (GitLab #2400)", () => {
  const seen: string[] = [];
  const inFile = (placed: Placed): string => {
    const evidence = evidenceIn(placed);
    seen.push(evidence);
    return evidence;
  };
  // [format, extension, above, the copy: a closing brace it does not open, then a multi-line string, a credential and a neighbour]
  const AT_A_BRACE: Array<[string, string, string, string, string]> = [
    ["typescript", "ts", `function load() {\n  go();\n`, "}\nconst label = `plain ${stage}`;\nconst signingKey = \"" + V + "\";\nconst k = \"KEPT\";", "}\nconst label = `plain ${stage}`;\nconst signingKey = [REDACTED];\nconst k = \"KEPT\";"],
    ["python", "py", `CONFIG = {\n    "region": stage,\n`, `}\nnote = """plain"""\nsigning_key = "${V}"\nk = "KEPT"`, `}\nnote = """plain"""\nsigning_key = [REDACTED]\nk = "KEPT"`],
    ["csharp", "cs", `void Load()\n{\n    Go();\n`, `}\nvar note = """plain""";\nvar signingKey = "${V}";\nvar k = "KEPT";`, `}\nvar note = """plain""";\nvar signingKey = [REDACTED];\nvar k = "KEPT";`],
    // Kotlin statements have no terminator this model reads, so the three declarations are one statement, which names a credential.
    ["kotlin", "kt", `fun load() {\n    go()\n`, `}\nval note = """plain"""\nval signingKey = "${V}"\nval k = "KEPT"`, `}\nval note = [REDACTED]\nval signingKey = [REDACTED]\nval k = [REDACTED]`],
  ];
  it.each(AT_A_BRACE)("%s: a copy that starts at a closing brace and later holds a multi-line string is quoted", (format, extension, above, copy, quoted) => {
    const placed = cloneIn(format, extension, copy, [above]);
    expect(inFile(placed)).toBe(`${asWritten(quoted)} ${NOTE_IN_FILES}`);
    // Judged alone it has no sure start, and says so (or, in the JavaScript family, quotes no text).
    expect(evidenceAlone(placed)).toMatch(format === "typescript" ? /JavaScript-family source code/ : /the copy closes a brace that it does not open and later holds a multi-line string/);
  });

  it("tells a mark that opens a string from one that closes a string above the copy", () => {
    const opens = cloneIn("python", "py", `"""\n${V}\n"""\nk = "KEPT"`, ["PASSWORD = "]);
    expect(inFile(opens)).toBe(`[REDACTED] / k = "KEPT" ${NOTE_IN_FILES}`);
    expect(evidenceAlone(opens)).toMatch(/the copy starts at a point where a multi-line string from above it could end/);
    const brace = cloneIn("python", "py", `{\n    "region": "eu",\n}\nnote = """plain"""\nk = "KEPT"`, ["SETTINGS = "]);
    expect(inFile(brace)).toBe(asWritten(`{\n    "region": "eu",\n}\nnote = """plain"""\nk = "KEPT"`));
    expect(evidenceAlone(brace)).toMatch(/the copy starts at a point where a multi-line string from above it could end/);
    // The same first mark, closing a string that began above the copy: the copy starts inside that string.
    const closes = cloneIn("python", "py", `"""\nsigning_key = "${V}"\nnote = """`, [`NOTE = """see\n`, `tail"""\n`]);
    expect(inFile(closes)).toBe(notQuoted("python", PARTIAL_LITERAL));
  });

  it("quotes a copy that ends at the closing mark of a multi-line string", () => {
    for (const [format, extension, copy] of [
      ["python", "py", `signing_key = load()\nnote = """plain"""`], ["kotlin", "kt", `val label = load()\nval note = """plain"""`],
      ["csharp", "cs", `var signingKey = Load();\nvar note = """plain"""`], ["typescript", "ts", "const signingKey = load();\nconst note = `plain`"],
    ] as const) {
      const placed = cloneIn(format, extension, copy, [""], [""]);
      expect(inFile(placed)).toBe(asWritten(copy));
      if (format !== "typescript") expect(evidenceAlone(placed)).toMatch(/the copy ends at the closing mark of a multi-line string/);
    }
  });

  // 383-S3-1's copies, in the files they come from: each starts inside an interpolation, after the token that differs.
  it("reads a copy that starts inside an interpolation by what its file shows", () => {
    const script = cloneIn("typescript", "ts", ")}/hook?passphrase=" + V + "`;\nconst neighbour_7 = 1;\nconst note = `", ["const hook = `https://x.example/${f(a", "tail`;\n"], ["const hook = `https://x.example/${f(b", "tail`;\n"]);
    // The template's last piece names a credential in its own text; the copy ends one mark into the next template.
    expect(inFile(script)).toBe(`)[REDACTED]; / const neighbour_7 = 1; / const note = [REDACTED] ${NOTE_IN_FILES_AND_PARTIAL}`);
    const plain = cloneIn("typescript", "ts", ")}/hook?id=" + V + "`;\nconst neighbour_7 = 1;", ["const hook = `https://x.example/${f(a"], ["const hook = `https://x.example/${f(b"]);
    expect(inFile(plain)).toBe(`)}/hook?id=${V}\`; / const neighbour_7 = 1;`);
    // A hand-written lexer reads a string that carries code as one token: the copy starts partway through it.
    for (const [format, extension, above, copy, below] of [
      ["python", "py", `hook = f"""https://x.example/{f(a`, `)}/hook?passphrase=${V}"""\nneighbour_7 = 1\nnote = f"""`, `tail"""\n`],
      ["kotlin", "kt", `val hook = """https://x.example/\${f(a`, `)}/hook?passphrase=${V}"""\nval neighbour_7 = 1\nval note = """`, `tail"""\n`],
      ["csharp", "cs", `var hook = $"""\nhttps://x.example/{f(a`, `)}/hook?passphrase=${V}\n""";\nvar neighbour_7 = 1;\nvar note = $"""`, `\ntail\n""";\n`],
    ] as const) {
      const placed = cloneIn(format, extension, copy, [above, below]);
      expect(inFile(placed)).toBe(notQuoted(format, PARTIAL_LITERAL));
      expect(evidenceAlone(placed)).toMatch(/the copy closes a brace that it does not open and later holds a multi-line string/);
    }
  });

  it("with its files, no clone above is told its start is uncertain", () => {
    expect(seen.length).toBeGreaterThanOrEqual(16);
    expect(seen.filter((evidence) => UNCERTAIN_START.test(evidence))).toEqual([]);
  });
});

describe("(k) a file that is not there, or that this report did not read through (GitLab #2400)", () => {
  const copy = `log(stage)\n    return "${V}"\n\nk = "KEPT"`;
  const placed = cloneIn("python", "py", copy, [`def get_signing_key():\n    `]);
  const script = cloneIn("typescript", "ts", `log(stage);\n  return "${V}";\n}\nconst k = "KEPT";`, [`export function getSigningKey() {\n  `]);
  const withFiles = (duplicate: Duplicate, source: CloneSource): string => jscpdToFindings(reportOf([duplicate]), source)[0]!.evidence;

  it("judges the copied text alone, and says what it said before, when a file is not readable", () => {
    const alone = evidenceAlone(placed);
    expect(alone).toBe(asWritten(copy));
    for (const gone of [["src/a"], ["lib/b"], ["src/a", "lib/b"]]) {
      const without = (files: ReadonlyMap<string, string>): CloneSource => (name) => (gone.some((stem) => name.startsWith(stem)) ? undefined : reading(files)(name));
      expect(withFiles(placed.duplicate, without(placed.files))).toBe(alone);
      expect(withFiles(script.duplicate, without(script.files))).toBe(SLASH_FORMAT);
    }
    expect(evidenceIn(script)).toBe(`log(stage); /   return [REDACTED]; / } / const k = "KEPT"; ${NOTE_IN_FILES}`);
    // The file is there and does not hold the copy where the report says: it changed after jscpd read it.
    const moved = new Map([...placed.files].map(([name, text]) => [name, `# a new first line\n${text}`]));
    expect(withFiles(placed.duplicate, reading(moved))).toBe(alone);
    // The second copy's start is not given, or is no place in its file.
    const lineOnlyRef = (ref: Duplicate["firstFile"]): Duplicate["firstFile"] => ({ name: ref.name, start: ref.start, end: ref.end });
    expect(withFiles({ ...placed.duplicate, secondFile: lineOnlyRef(placed.duplicate.secondFile) }, reading(placed.files))).toBe(alone);
    for (const startLoc of [{ line: 99, column: 1 }, { line: 1, column: 999 }, { line: 0, column: 1 }, { line: 1.5, column: 1 }]) {
      expect(withFiles({ ...placed.duplicate, secondFile: { ...placed.duplicate.secondFile, startLoc } }, reading(placed.files))).toBe(alone);
    }
    // A report built by hand names a start line only: the copy is found on it.
    const lineOnly = lineOnlyRef(placed.duplicate.firstFile);
    expect(withFiles({ ...placed.duplicate, firstFile: lineOnly }, reading(placed.files))).toBe(evidenceIn(placed));
    expect(withFiles({ ...placed.duplicate, firstFile: { ...lineOnly, start: lineOnly.start + 1 } }, reading(placed.files))).toBe(alone);
    expect(evidenceIn(placed)).toBe(`log(stage) /     return [REDACTED] /  / k = "KEPT" ${NOTE_IN_FILES}`);
  });

  it("withholds the quote when a file is over the size limit, whichever copy it holds", () => {
    const [first, second] = [...placed.files.keys()] as [string, string];
    for (const large of [first, second]) {
      expect(withFiles(placed.duplicate, (name) => (name === large ? { tooLarge: true } : reading(placed.files)(name)))).toBe(notQuoted("python", TOO_LARGE));
    }
    // A reader that hands over a text past the limit all the same.
    const long = cloneIn("python", "py", copy, [`# ${"x".repeat(CLONE_FILE_LIMIT)}\ndef get_label():\n    `]);
    expect(evidenceIn(long)).toBe(notQuoted("python", TOO_LARGE));
    expect(TOO_LARGE).toContain(CLONE_FILE_LIMIT.toLocaleString("en-US"));
    // A file that is too large withholds the quote even when the other file is not there.
    expect(withFiles(placed.duplicate, (name) => (name === first ? undefined : { tooLarge: true }))).toBe(notQuoted("python", TOO_LARGE));
  });

  it.each([
    ["a syntax error above the copy", `const broken = (;\n`],
    ["a string that does not close", `const open = "abc\n`],
    ["nesting the parser overflows on", `const deep = ${"(".repeat(20_000)}1${")".repeat(20_000)};\n`],
    ["a merge conflict marker", `<<<<<<< HEAD\nconst a = 1;\n=======\nconst a = 2;\n>>>>>>> other\n`],
  ])("withholds a JavaScript-family quote when its file has %s", (_label, broken) => {
    const copyText = `log(stage);\n  return "${V}";\n}\nconst k = "KEPT";`;
    expect(evidenceIn(cloneIn("typescript", "ts", copyText, [`${broken}export function getLabel() {\n  `]))).toBe(notQuoted("typescript", FILE_SYNTAX));
    // In the second file alone it withholds the quote as well.
    expect(evidenceIn(cloneIn("typescript", "ts", copyText, [`export function getLabel() {\n  `], [`${broken}export function getLabel() {\n  `]))).toBe(notQuoted("typescript", FILE_SYNTAX));
  });

  it("withholds a JavaScript quote where an HTML-like comment would change what is code", () => {
    const body = `log(stage);\n  return '${V}';\n}\nconst k = 'KEPT';`;
    // In a JavaScript file `<!--` starts a comment; TypeScript's parser reads it as operators, with no error.
    expect(evidenceIn(cloneIn("javascript", "js", body, [`x = y <!--apiKeyVq7\nfunction getLabel() {\n  `]))).toBe(notQuoted("javascript", FILE_SYNTAX));
    expect(evidenceIn(cloneIn("javascript", "js", body, [`x = 1\n--> apiKeyVq7\nfunction getLabel() {\n  `]))).toBe(notQuoted("javascript", FILE_SYNTAX));
    // `x --> 0` inside a line is two operators in every reading, and a TypeScript file has no such comment.
    expect(evidenceIn(cloneIn("javascript", "js", body, [`while (x --> 0) go();\nfunction getLabel() {\n  `]))).toBe(asWritten(body));
    expect(evidenceIn(cloneIn("typescript", "ts", body, [`const x = y <!--z;\nfunction getLabel() {\n  `]))).toBe(asWritten(body));
  });

  it("withholds a quote when a hand-lexed file has a string that does not close, or brackets that do not pair up", () => {
    expect(evidenceIn(cloneIn("python", "py", copy, [`note = "abc\ndef get_label():\n    `]))).toBe(notQuoted("python", FILE_UNREAD));
    expect(evidenceIn(cloneIn("python", "py", copy, [`def get_label():\n    `, `\nnote = """never closed\n`]))).toBe(notQuoted("python", FILE_UNREAD));
    expect(evidenceIn(cloneIn("python", "py", copy, [`def get_label():\n    `], [`note = 'abc\ndef get_label():\n    `]))).toBe(notQuoted("python", FILE_UNREAD));
    const java = `log(stage);\n    return "${V}";\n  }\n  String k = "KEPT";\n}`;
    const header = `class A {\n  String getLabel() {\n    `;
    expect(evidenceIn(cloneIn("java", "java", java, [header]))).toBe(asWritten(java));
    expect(evidenceIn(cloneIn("java", "java", java, [`}\n${header}`]))).toBe(notQuoted("java", FILE_UNPAIRED));
    expect(evidenceIn(cloneIn("java", "java", java, [`class Open {\n${header}`]))).toBe(notQuoted("java", FILE_UNPAIRED));
    expect(evidenceIn(cloneIn("java", "java", java, [`int[] a = (1];\n${header}`]))).toBe(notQuoted("java", FILE_UNPAIRED));
    expect(evidenceIn(cloneIn("java", "java", java, [header], [`class Open {\n${header}`]))).toBe(notQuoted("java", FILE_UNPAIRED));
  });

  it("withholds the quote when the second copy does not begin as the first does", () => {
    const elsewhere = { ...placed.duplicate, secondFile: { ...placed.duplicate.secondFile, startLoc: { line: 1, column: 1 } } };
    expect(withFiles(elsewhere, reading(placed.files))).toBe(notQuoted("python", COPIES_UNMATCHED));
    const scriptElsewhere = { ...script.duplicate, secondFile: { ...script.duplicate.secondFile, startLoc: { line: 1, column: 1 } } };
    expect(withFiles(scriptElsewhere, reading(script.files))).toBe(notQuoted("typescript", COPIES_UNMATCHED));
  });

  it("states what this report found in each sentence, and never claims a credential", () => {
    for (const sentence of [TOO_LARGE, FILE_UNREAD, FILE_UNPAIRED, FILE_SYNTAX, PARTIAL_LITERAL, COPIES_UNMATCHED]) expect(sentence).not.toMatch(/names a credential/);
    expect(NOTE_PARTIAL).toContain("the part of a string or comment that the copy starts or ends partway through");
    // Only the cut piece is hidden, and the note says only that.
    expect(evidenceIn(cloneIn("typescript", "ts", "const k = 1;\nconst note = `", ["", "tail`;\n"]))).toBe(`const k = 1; / const note = [REDACTED] ${NOTE_PARTIAL}`);
  });
});

describe("(l) the second file's names reach as far as the two copies agree (GitLab #2400)", () => {
  const named = `function getSigningKey() {\n  `, plain = `function getLabel() {\n  `;

  it("applies them up to the token where the copies part, and judges the rest by the quoted file alone", () => {
    // jscpd chains frames, so the first file's text can run on past what the second file holds (see the module).
    const first = `log(stage);\n  const one = "${V}";\n  run(one);\n  const two = "second-value";\n}`;
    const second = `log(stage);\n  const one = "${V}";\n  halt();\n}`;
    expect(evidenceIn(cloneIn("typescript", "ts", first, [plain], [named], second))).toBe(`log(stage); /   const one = [REDACTED]; /   run(one); /   const two = "second-value"; / } ${NOTE_IN_FILES}`);
    // The other way round the quoted file names the credential itself, to its end.
    expect(evidenceIn(cloneIn("typescript", "ts", first, [named], [plain], second))).toBe(`log(stage); /   const one = [REDACTED]; /   run(one); /   const two = [REDACTED]; / } ${NOTE_IN_FILES}`);
  });

  it("reads past the one token jscpd adds to a fragment after the last shared one", () => {
    const body = `log(stage);\n  return "${V}";\n}\nconst after = `;
    expect(evidenceIn(cloneIn("typescript", "ts", `${body}1`, [plain, ";\n"], [named, ";\n"], `${body}2`))).toBe(`log(stage); /   return [REDACTED]; / } / const after = 1 ${NOTE_IN_FILES}`);
  });

  it("keeps step when the copies differ in comments, letter case or layout, as jscpd's own settings allow", () => {
    const first = `log(stage);\n  // only in the first copy\n  return "${V}";\n}`;
    // `weak` mode leaves comments out of the comparison.
    expect(evidenceIn(cloneIn("typescript", "ts", first, [plain], [named], `log(stage);\n  return "${V}"; // only in the second\n}`))).toBe(`log(stage); /   // only in the first copy /   return [REDACTED]; / } ${NOTE_IN_FILES}`);
    // `ignoreCase` compares lower-cased tokens.
    expect(evidenceIn(cloneIn("typescript", "ts", `log(stage);\n  return "${V}";\n}`, [plain], [named], `LOG(Stage);\n  return "${V.toUpperCase()}";\n}`))).toBe(`log(stage); /   return [REDACTED]; / } ${NOTE_IN_FILES}`);
    // Line ends and indentation are never compared: a block that is a function's body in one file and a method's in the other.
    const py = `log(stage)\n    return "${V}"\n`;
    expect(evidenceIn(cloneIn("python", "py", py, [`def get_label():\n    `], [`class Tokens:\n    def get(self):\n        `], `log(stage)\n        return "${V}"\n`))).toBe(`log(stage) /     return [REDACTED] /  ${NOTE_IN_FILES}`);
  });

  it("reads both copies of a clone inside one file", () => {
    const body = `log(stage);\n  return "${V}";\n}\n`;
    const text = `${named}${body}${plain}${body}`;
    const name = "src/keys.ts";
    const at = (offset: number) => ({ name, start: placeOf(text, offset).line, end: placeOf(text, offset + body.length).line, startLoc: placeOf(text, offset) });
    const [inNamed, inPlain] = [named.length, named.length + body.length + plain.length];
    for (const [first, second] of [[inPlain, inNamed], [inNamed, inPlain]] as const) {
      const duplicate = { format: "typescript", lines: 12, tokens: 90, fragment: body, firstFile: at(first), secondFile: at(second) };
      expect(jscpdToFindings(reportOf([duplicate]), reading(new Map([[name, text]])))[0]!.evidence).toBe(`log(stage); /   return [REDACTED]; / } /  ${NOTE_IN_FILES}`);
    }
  });
});

describe("(m) several clones in one run, in every order (GitLab #2400)", () => {
  // [format, extension, a function of that name around a body, three bodies, the function names]
  const SETS: Array<[string, string, (name: string, body: string) => string, [string, string, string], string[]]> = [
    ["typescript", "ts", (name, body) => `export function ${name}() {\n  ${body}}\n`, [`log(one);\n  return "${V}";\n`, `log(two);\n  return "second-value";\n`, `log(three);\n  return "third-value";\n`],
      ["getSigningKey", "getLabel", "getTitle", "getNote", "getToken", "getPlain", "getOther"]],
    ["python", "py", (name, body) => `def ${name}():\n    ${body}\n`, [`log(one)\n    return "${V}"\n`, `log(two)\n    return "second-value"\n`, `log(three)\n    return "third-value"\n`],
      ["get_signing_key", "get_label", "get_title", "get_note", "get_token", "get_plain", "get_other"]],
  ];
  /** Where `body` is in a file of `files`, as jscpd reports a copy. */
  const placed = (files: ReadonlyMap<string, string>) => (name: string, body: string) => {
    const text = files.get(name)!;
    const offset = text.indexOf(body);
    return { name, start: placeOf(text, offset).line, end: placeOf(text, offset + body.length).line, startLoc: placeOf(text, offset) };
  };
  const ORDERS: number[][] = [];
  const permute = (rest: number[], taken: number[]): void => {
    if (rest.length === 0) ORDERS.push(taken);
    rest.forEach((item, index) => permute([...rest.slice(0, index), ...rest.slice(index + 1)], [...taken, item]));
  };
  permute([0, 1, 2, 3, 4], []);

  // Three files, three copied bodies and five clones between them. Each file is the first copy of one clone and the
  // second of another, two clones share a file at different places, and what is hidden differs clone by clone. A
  // reading kept from one clone, or from one file, to the next would show here and in no row that holds one clone.
  // 404-R2-1: jscpd reports three matching copies as pairs. The second body is in all three files, under a
  // credential's name in one of them only, and its clone between the other two files is hidden with the rest: the same
  // value is under that name in the third copy. In a report of its own that clone prints, as nothing in it says more.
  it.each(SETS)("%s: a name above one copy hides the value in every clone of that text, in every order, and each file is read once", (format, extension, wrap, [bodyOne, bodyTwo, bodyThree], [key, label, title, note, token, plain, other]) => {
    const files = new Map([
      [`src/keys.${extension}`, wrap(key!, bodyOne) + wrap(label!, bodyTwo)],
      [`lib/labels.${extension}`, wrap(title!, bodyOne) + wrap(note!, bodyTwo) + wrap(plain!, bodyThree)],
      // Not `lib/tokens`: a path that names a credential hides every literal by itself (GitLab #2430, the rows below).
      [`lib/extra.${extension}`, wrap(token!, bodyTwo) + wrap(other!, bodyThree)],
    ]);
    const at = placed(files);
    const [keys, labels, extra] = [...files.keys()] as [string, string, string];
    const clone = (body: string, first: string, second: string): Duplicate => ({ format, lines: 12, tokens: 90, fragment: body, firstFile: at(first, body), secondFile: at(second, body) });
    const clones = [clone(bodyOne, keys, labels), clone(bodyTwo, keys, labels), clone(bodyTwo, labels, extra), clone(bodyTwo, extra, keys), clone(bodyThree, labels, extra)];
    // Each clone in a report of its own: the second one's two files name no credential, and it is quoted as written.
    const single = clones.map((duplicate) => jscpdToFindings(reportOf([duplicate]), reading(files))[0]!.evidence);
    expect(single.map((evidence) => evidence.includes("[REDACTED]"))).toEqual([true, false, true, true, false]);
    expect(single[1]).toBe(asWritten(bodyTwo));
    // In one report the third file's name reaches it through the two clones that share its text.
    const together = jscpdToFindings(reportOf(clones), reading(files)).map((finding) => finding.evidence);
    expect(together.map((evidence) => evidence.includes("[REDACTED]"))).toEqual([true, true, true, true, false]);
    expect(together[1]).toBe(`${asWritten(bodyTwo).replace('"second-value"', "[REDACTED]")} ${NOTE_IN_FILES}`);
    expect(together.filter((_, index) => index !== 1)).toEqual(single.filter((_, index) => index !== 1));
    // The third body is under no credential's name anywhere, in the same files: it stays quoted.
    expect(together[4]).toBe(asWritten(bodyThree));
    for (const evidence of together) for (const hidden of [V, "second-value"]) expect(evidence).not.toContain(hidden);

    expect(ORDERS.length).toBe(120);
    for (const order of ORDERS) {
      let reads = 0;
      const findings = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), (name) => { reads++; return reading(files)(name); });
      expect(findings.map((finding) => finding.evidence)).toEqual(order.map((index) => together[index]));
      expect(reads).toBe(3);
    }
  });

  // GitLab #2430 and 404-R2-1: the path verdict belongs to a group of clones, not to a pair. MEASURED by the review
  // through real jscpd at 79bb6a713: with the same text in `config/secrets.ts` and two ordinary files, the pair that
  // named the secrets file was hidden and the pair between the other two printed the value. Four files under ordinary
  // function names: the first body is in all four, one of them at a path that names a credential, and the clones of it
  // are a chain (secrets-form, labels-form, extra-labels). The second body is in the same ordinary files, on other
  // lines, and in no file named for a credential: sharing a file is not sharing copied lines.
  it.each(SETS)("%s: a path that names a credential hides every clone that shares copied lines with one in that file, and no other, in every order", (format, extension, wrap, [bodyOne, bodyTwo]) => {
    const files = new Map([
      [`config/secrets.${extension}`, wrap("first", bodyOne)],
      [`src/components/form.${extension}`, wrap("second", bodyOne) + wrap("third", bodyTwo)],
      [`lib/labels.${extension}`, wrap("fourth", bodyOne) + wrap("fifth", bodyTwo)],
      [`lib/extra.${extension}`, wrap("sixth", bodyOne) + wrap("seventh", bodyTwo)],
    ]);
    const at = placed(files);
    const [secrets, form, labels, extra] = [...files.keys()] as [string, string, string, string];
    const clone = (body: string, first: string, second: string): Duplicate => ({ format, lines: 12, tokens: 90, fragment: body, firstFile: at(first, body), secondFile: at(second, body) });
    const clones = [clone(bodyOne, secrets, form), clone(bodyOne, labels, form), clone(bodyOne, extra, labels), clone(bodyTwo, form, labels), clone(bodyTwo, extra, labels)];
    const NOTES = [NOTE_PATH, NOTE_PATH_SHARED, NOTE_PATH_SHARED, "", ""];
    for (const withFiles of [true, false]) {
      // Without its files a TypeScript clone quotes no text at all, so only the Python set is judged alone.
      if (!withFiles && KEPT_FOR_2400.has(format)) continue;
      const source = withFiles ? reading(files) : undefined;
      // In a report of its own, only the clone that names the secrets file is hidden.
      const single = clones.map((duplicate) => jscpdToFindings(reportOf([duplicate]), source)[0]!.evidence);
      expect(single.map((evidence) => evidence.includes("[REDACTED]"))).toEqual([true, false, false, false, false]);
      expect(single[1]).toBe(asWritten(bodyOne));
      const together = jscpdToFindings(reportOf(clones), source).map((finding) => finding.evidence);
      together.forEach((evidence, index) => {
        expect(evidence).not.toMatch(WITHHELD);
        if (NOTES[index] === "") expect([index, evidence]).toEqual([index, asWritten(bodyTwo)]);
        else {
          expect([index, evidence.endsWith(NOTES[index]!)]).toEqual([index, true]);
          expect(evidence).not.toContain(V);
          expect(evidence.replace(` ${NOTES[index]}`, "")).toBe(asWritten(bodyOne).replace(`"${V}"`, "[REDACTED]"));
        }
      });
      for (const order of ORDERS) {
        const findings = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), source);
        expect(findings.map((finding) => finding.evidence)).toEqual(order.map((index) => together[index]));
      }
    }
  });

  // A second copy's reported end is not its own (the module says how jscpd comes by it; GitLab #2428). One clone copies
  // the last line of a body from the secrets file; another copies the whole body, and the report gives its second
  // copy an end on its first line. Their lines in the shared file still overlap, by the length of the copied text.
  it.each(SETS)("%s: a second copy reported to end where it starts still shares its lines", (format, extension, wrap, [bodyOne]) => {
    const files = new Map([
      [`config/secrets.${extension}`, wrap("first", bodyOne)],
      [`src/components/form.${extension}`, wrap("second", bodyOne)],
      [`lib/labels.${extension}`, wrap("third", bodyOne)],
    ]);
    const at = placed(files);
    const [secrets, form, labels] = [...files.keys()] as [string, string, string];
    const tail = bodyOne.slice(bodyOne.indexOf("return"));
    const whole = at(form, bodyOne);
    const clones: Duplicate[] = [
      { format, lines: 12, tokens: 90, fragment: tail, firstFile: at(secrets, tail), secondFile: at(form, tail) },
      { format, lines: 12, tokens: 90, fragment: bodyOne, firstFile: at(labels, bodyOne), secondFile: { ...whole, end: whole.start } },
    ];
    expect(whole.start).toBeLessThan(at(form, tail).start);
    const hidden = (copy: string): string => asWritten(copy).replace(`"${V}"`, "[REDACTED]");
    for (const order of [[0, 1], [1, 0]]) {
      const evidence = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), reading(files)).map((finding) => finding.evidence);
      expect(evidence[order.indexOf(0)]).toBe(`${hidden(tail)} ${NOTE_PATH}`);
      expect(evidence[order.indexOf(1)]).toBe(`${hidden(bodyOne)} ${NOTE_PATH_SHARED}`);
    }
    // The whole-body clone in a report of its own is quoted as written.
    expect(jscpdToFindings(reportOf([clones[1]!]), reading(files))[0]!.evidence).toBe(asWritten(bodyOne));
  });

  // 404-R3-1: a clone under the 10-line floor gets no finding of its own, and it still says which files hold the same
  // text. MEASURED by the review through real jscpd at fb56d9c5a: a 6-line block in `api-keys/stripe.ts` and at the top
  // of two longer files gave a 7-line clone that named the keys file and a 21-line clone between the other two, and
  // the longer one printed the values. Here the only clone with a finding reaches the secrets file through two clones
  // under the floor, one of them between two places in one file.
  const SIX_ORDERS = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
  it.each(SETS)("%s: a clone under the significance floor carries the path of its file to the clone that is quoted, in every order", (format, extension, wrap, [bodyOne]) => {
    const files = new Map([
      [`config/secrets.${extension}`, wrap("first", bodyOne)],
      [`src/components/form.${extension}`, wrap("second", bodyOne) + wrap("third", bodyOne)],
      [`lib/labels.${extension}`, wrap("fourth", bodyOne)],
    ]);
    const at = placed(files);
    const [secrets, form, labels] = [...files.keys()] as [string, string, string];
    const text = files.get(form)!;
    const again = text.indexOf(bodyOne, text.indexOf(bodyOne) + 1);
    const lower = { name: form, start: placeOf(text, again).line, end: placeOf(text, again + bodyOne.length).line, startLoc: placeOf(text, again) };
    const clones: Duplicate[] = [
      { format, lines: 7, tokens: 90, fragment: bodyOne, firstFile: at(secrets, bodyOne), secondFile: at(form, bodyOne) },
      { format, lines: 7, tokens: 90, fragment: bodyOne, firstFile: at(form, bodyOne), secondFile: lower },
      { format, lines: 12, tokens: 90, fragment: bodyOne, firstFile: at(labels, bodyOne), secondFile: lower },
    ];
    const quotedOf = (findings: ReturnType<typeof jscpdToFindings>) => findings.filter((finding) => finding.title.startsWith("Duplicated code"));
    for (const withFiles of [true, false]) {
      if (!withFiles && KEPT_FOR_2400.has(format)) continue;
      const source = withFiles ? reading(files) : undefined;
      for (const order of SIX_ORDERS) {
        const findings = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), source);
        // One finding, for the one clone at the floor; the two under it are counted in the rows that disclose them.
        expect(quotedOf(findings).map((finding) => finding.evidence)).toEqual([`${asWritten(bodyOne).replace(`"${V}"`, "[REDACTED]")} ${NOTE_PATH_SHARED}`]);
        expect(findings.map((finding) => finding.id).sort()).toEqual(["M4-00", "M4-01", "M4-SELF-00"]);
        expect(JSON.stringify(findings)).not.toContain(V);
      }
      // Without the two clones under the floor nothing ties the quoted clone to the secrets file.
      expect(jscpdToFindings(reportOf([clones[2]!]), source)[0]!.evidence).toBe(asWritten(bodyOne));
    }
  });

  // GitLab #2459: two clones in one run, each between two files of its own text: one between ordinary `secret…` words
  // (`secretary`, `secretariat`), one between `secrets` and `secretary` files. A verdict kept from the first clone's files
  // would show in the second's, and the other way round, so every order is read, with the files and without.
  it.each(SETS)("%s: a path part that is an ordinary `secret…` word is quoted as written, one that names a secret hides, in every order of one run (GitLab #2459)", (format, extension, wrap, [bodyOne, bodyTwo]) => {
    const files = new Map([
      [`src/secretary.${extension}`, wrap("first", bodyOne)],
      [`lib/secretariat/office.${extension}`, wrap("second", bodyOne)],
      [`src/secretary.${extension}.d/secrets.${extension}`, wrap("third", bodyTwo)],
      [`lib/secretion.${extension}`, wrap("fourth", bodyTwo)],
    ]);
    const at = placed(files);
    const [secretary, office, secrets, secretion] = [...files.keys()] as [string, string, string, string];
    const clones: Duplicate[] = [
      { format, lines: 12, tokens: 90, fragment: bodyOne, firstFile: at(secretary, bodyOne), secondFile: at(office, bodyOne) },
      { format, lines: 12, tokens: 90, fragment: bodyTwo, firstFile: at(secrets, bodyTwo), secondFile: at(secretion, bodyTwo) },
    ];
    for (const withFiles of [true, false]) {
      if (!withFiles && KEPT_FOR_2400.has(format)) continue;
      const source = withFiles ? reading(files) : undefined;
      for (const order of [[0, 1], [1, 0]]) {
        const findings = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), source);
        const evidence = (copy: Duplicate): string => findings.find((finding) => finding.location.startsWith(`${copy.firstFile.name}:`))!.evidence;
        expect(evidence(clones[0]!)).toBe(asWritten(bodyOne));
        expect(evidence(clones[1]!)).toBe(`${asWritten(bodyTwo).replace(/"[^"]*"/g, "[REDACTED]")} ${NOTE_PATH}`);
      }
    }
  });

  // 404-R3-1, the same for a name: the function that names a credential is around the copy in one file only, and the
  // clone that names that file is under the floor.
  it.each(SETS)("%s: a clone under the significance floor carries the name above its copy to the clone that is quoted, in both orders", (format, extension, wrap, [, bodyTwo], [key, label, , note]) => {
    const files = new Map([
      [`src/keys.${extension}`, wrap(key!, bodyTwo)],
      [`lib/labels.${extension}`, wrap(label!, bodyTwo)],
      [`lib/extra.${extension}`, wrap(note!, bodyTwo)],
    ]);
    const at = placed(files);
    const [keys, labels, extra] = [...files.keys()] as [string, string, string];
    const clones: Duplicate[] = [
      { format, lines: 7, tokens: 90, fragment: bodyTwo, firstFile: at(keys, bodyTwo), secondFile: at(labels, bodyTwo) },
      { format, lines: 12, tokens: 90, fragment: bodyTwo, firstFile: at(extra, bodyTwo), secondFile: at(labels, bodyTwo) },
    ];
    for (const order of [[0, 1], [1, 0]]) {
      const findings = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), reading(files));
      expect(findings.find((finding) => finding.id === "M4-01")!.evidence).toBe(`${asWritten(bodyTwo).replace('"second-value"', "[REDACTED]")} ${NOTE_IN_FILES}`);
      expect(JSON.stringify(findings)).not.toContain("second-value");
    }
    expect(jscpdToFindings(reportOf([clones[1]!]), reading(files))[0]!.evidence).toBe(asWritten(bodyTwo));
  });

  // 404-S3-1: the lines a report gives for a second copy are not that copy's own (GitLab #2428), and counting the
  // fragment's lines from its start falls short when the second copy has more line breaks than the first. MEASURED by
  // the review through real jscpd at fb56d9c5a: `lib/a.ts:2-14 <-> lib/b.ts:2-13` for a copy that ends on line 38 of
  // lib/b.ts, beside `lib/b.ts:27-38 <-> zz/secrets.ts:2-13`, and the first printed what the second hid. So the group
  // is decided on the tokens the copies hold. The held text is under a call on one line in one file and over thirteen
  // in the other, and the second copy's end is given as its first line.
  const SPREAD: Array<[string, string, string, string, string, string]> = [
    ["typescript", "ts", "prepare(one, two);\n", `prepare(\n${"\n".repeat(8)}  one,\n\n\n\n  two);\n`, `log(one);\nconst stripe = "${V}";\nreport(two);`, `note(three);\nconst label = "plain-value";\nreport(four);`],
    ["python", "py", "prepare(one, two)\n", `prepare(\n${"\n".repeat(8)}    one,\n\n\n\n    two)\n`, `log(one)\nstripe = "${V}"\nreport(two)`, `note(three)\nlabel = "plain-value"\nreport(four)`],
  ];
  it.each(SPREAD)("%s: a path that names a credential hides a clone whose reported lines share none with the clone in that file, and no other, in every order", (format, extension, compactLead, spreadLead, held, other) => {
    const files = new Map([
      [`zz/secrets.${extension}`, `${held}\n`],
      [`lib/compact.${extension}`, `${compactLead}${held}\n\n${other}\n`],
      [`lib/spread.${extension}`, `${spreadLead}${held}\n\n${other}\n`],
    ]);
    const at = placed(files);
    const [secrets, compact, spread] = [...files.keys()] as [string, string, string];
    const whole = `${compactLead}${held}`;
    const start = { line: 1, column: 1 };
    const clones: Duplicate[] = [
      { format, lines: 12, tokens: 90, fragment: held, firstFile: at(spread, held), secondFile: at(secrets, held) },
      { format, lines: 12, tokens: 90, fragment: whole, firstFile: at(compact, whole), secondFile: { name: spread, start: 1, end: 1, startLoc: start } },
      { format, lines: 12, tokens: 90, fragment: other, firstFile: at(compact, other), secondFile: at(spread, other) },
    ];
    // The copy's lines as the report and the fragment give them stop short of the lines the secrets clone names.
    expect(1 + whole.split("\n").length).toBeLessThan(at(spread, held).start);
    const hidden = (copy: string): string => asWritten(copy).replace(`"${V}"`, "[REDACTED]");
    for (const order of SIX_ORDERS) {
      const evidence = jscpdToFindings(reportOf(order.map((index) => clones[index]!)), reading(files)).map((finding) => finding.evidence);
      expect(evidence[order.indexOf(0)]).toBe(`${hidden(held)} ${NOTE_PATH}`);
      expect(evidence[order.indexOf(1)]).toBe(`${hidden(whole)} ${NOTE_PATH_SHARED}`);
      // The same two files, other tokens: sharing a file is not sharing copied text.
      expect(evidence[order.indexOf(2)]).toBe(asWritten(other));
    }
    expect(jscpdToFindings(reportOf([clones[1]!]), reading(files))[0]!.evidence).toBe(asWritten(whole));
  });
});

describe("(n) reading the files grows in step with them (GitLab #2400)", () => {
  // [format, extension, what the file repeats above the copy, the copy]
  const UNITS: Array<[string, string, string, string]> = [
    ["typescript", "ts", "call([\"a\", { b: 'c' }], `d ${e / 2}`); // f\n", `const password = "${V}";`],
    ["tsx", "tsx", `export const row = <li key={id} className="row">item {id / 2}</li>;\n`, `const password = "${V}";`],
    ["javascript", "js", `const half = total / parts; /* per part */ const re = /[/"']/g;\n`, `const password = '${V}';`],
    ["python", "py", `def step(value, label="x"):\n    return f"{label}: {value / 3}"  # per third\n\n`, `password = "${V}"`],
    ["go", "go", "func step(value int) string {\n\treturn fmt.Sprintf(`%d`, value/3) // per third\n}\n", `var password = "${V}"`],
    ["java", "java", `class Step { String step(int v) { return "v: " + v / 3 + '"'; } } /* per third */\n`, `class K { String password = "${V}"; }`],
    ["kotlin", "kt", `fun step(v: Int): String { return "v: \${v / 3}" }\n`, `val password = "${V}"`],
    ["csharp", "cs", `class Step { string Go(int v) { return $"v: {v / 3}" + @"a""b"; } }\n`, `class K { string password = "${V}"; }`],
    ["rust", "rs", `fn step<'a>(v: &'a str) -> String { format!("v: {}", v) } // per third\n`, `const PASSWORD: &str = "${V}";`],
    ["cpp", "cpp", `const char* step(int v) { return R"x(v: "3")x"; } /* per third */\n`, `const char* password = "${V}";`],
    ["clojure", "clj", `(defn step [v] (str "v: " (/ v 3))) ; per third\n`, `(def password "${V}")`],
    ["dart", "dart", `String step(int v) { return 'v: \${v ~/ 3}' + r'\\d' + '''x'''; } /* per /* third */ */\n`, `var password = "${V}";`],
    ["solidity", "sol", `function step(uint v) public pure returns (string memory) { return unicode"v: ö"; } /* per third */\n`, `string constant password = "${V}";`],
    ["apex", "cls", `public String step(Integer v) { return 'v: ' + v / 3; } /* per third */\n`, `String password = '${V}';`],
  ];
  const stepsFor = (format: string, extension: string, unit: string, copy: string, length: number, clones = 1): number => {
    const { duplicate, files } = cloneIn(format, extension, copy, [unit.repeat(Math.ceil(length / unit.length))]);
    const meter = { steps: 0 };
    const quotes = quoteClones(Array.from({ length: clones }, () => duplicate), reading(files), meter);
    for (const quote of quotes) expect(quote!.text).toBe(copy.replace(/["'][^"']*["']/, "[REDACTED]"));
    return meter.steps;
  };
  it.each(UNITS)("%s: twice the file is at most twice the work", (format, extension, unit, copy) => {
    const small = stepsFor(format, extension, unit, copy, 60_000), large = stepsFor(format, extension, unit, copy, 120_000);
    expect(large).toBeLessThanOrEqual(8 * 2 * 120_000);
    expect(large).toBeLessThanOrEqual(2 * small + 64);
  });

  it("reads a file once for every clone that names it", () => {
    const [format, extension, unit, copy] = UNITS[0]!;
    const one = stepsFor(format, extension, unit, copy, 120_000), fifty = stepsFor(format, extension, unit, copy, 120_000, 50);
    // Fifty clones cost the two files once and fifty small copies, not fifty readings of the files.
    expect(fifty).toBeLessThan(one + 50 * 4 * copy.length);
  });

  it("hides a value at the end of a file just under the size limit", () => {
    const unit = "call([\"a\", { b: 'c' }], `d ${e}`);\n";
    const copy = `const signingKey = "${V}";`;
    const text = `${unit.repeat(Math.floor((CLONE_FILE_LIMIT - copy.length - 1) / unit.length))}${copy}\n`;
    expect(text.length).toBeGreaterThan(CLONE_FILE_LIMIT - unit.length);
    expect(text.length).toBeLessThanOrEqual(CLONE_FILE_LIMIT);
    // Both copies are the same lines of one file, so the megabyte is read once.
    const at = text.length - copy.length - 1;
    const ref = { name: "src/big.ts", start: placeOf(text, at).line, end: placeOf(text, at).line, startLoc: placeOf(text, at) };
    const [finding] = jscpdToFindings(reportOf([{ format: "typescript", lines: 12, tokens: 90, fragment: copy, firstFile: ref, secondFile: ref }]), () => ({ text }));
    expect(finding!.evidence).toBe(`const signingKey = [REDACTED]; ${NOTE_IN_FILES}`);
  });
});

describe("(o) the generated grid, each copy in its file (GitLab #2400)", () => {
  const cases = gridCases();
  const EXTENSION: Record<string, string> = { typescript: "ts", tsx: "tsx", python: "py", go: "go", java: "java", kotlin: "kt", csharp: "cs", rust: "rs", clojure: "clj", cpp: "cpp", dart: "dart", solidity: "sol", apex: "cls" };
  const SCRIPT = new Set(["typescript", "tsx"]);

  it("places every keyless copy after the name it lost, and every copy that starts inside a string after that string's start", () => {
    expect(cases.filter((row) => row.above !== "").length).toBe(cases.filter((row) => row.inside || row.id.endsWith("/keyless")).length);
    for (const row of cases.filter((row) => row.id.endsWith("/keyless"))) expect(row.above).toMatch(/\S\s*$/);
  });

  it.each(Object.keys(EXTENSION))("%s: read in its file, no case prints its value, every case keeps a preview unless a hand-lexed copy starts inside a string, and the neighbouring statement is quoted", (format) => {
    const rows = cases.filter((row) => row.format === format);
    expect(rows.length).toBeGreaterThan(200);
    const printed: string[] = [], withheld: string[] = [], neighbourLost: string[] = [], uncertain: string[] = [];
    for (const row of rows) {
      const evidence = evidenceIn(cloneIn(row.format, EXTENSION[format]!, row.fragment, [row.above, row.below]));
      if (evidence.includes(row.value)) printed.push(row.id);
      if (UNCERTAIN_START.test(evidence)) uncertain.push(row.id);
      if (row.inside && !SCRIPT.has(format)) {
        if (evidence !== notQuoted(format, PARTIAL_LITERAL)) withheld.push(row.id);
      } else if (WITHHELD.test(evidence)) withheld.push(row.id);
      else if (row.neighbourKept && !evidence.includes("…") && !evidence.includes(`"neighbour_7"`)) neighbourLost.push(row.id);
    }
    expect(printed).toEqual([]);
    expect(withheld).toEqual([]);
    expect(neighbourLost).toEqual([]);
    expect(uncertain).toEqual([]);
  });
});

// The grid above varies the statement that holds a value. This one varies what is AROUND the copy: a name (six
// credential names, and an ordinary one as the control) x the construct that carries it above the copy x what the
// copy holds. Every copy starts after its first statement's differing token, as a clone does, so no name is in it.
describe("(q) the context grid: names x what encloses the copy x what the copy holds (GitLab #2400)", () => {
  interface Family {
    format: string; extension: string; names: string[]; plain: string;
    /** What encloses the copy: `body` is the copy's lines, indented to the depth given. */
    wrappers: Record<string, (name: string, body: (depth: number) => string) => string>;
    /** What the copy holds, as lines; the first is the statement the clone starts partway through. */
    bodies: Record<string, (value: string) => string[]>;
    /** Where in the first line the copy starts. */
    startsAt: string;
    indent: string;
  }
  const spoken = (name: string): string => name.replace(/[_-]|(?<=[a-z])(?=[A-Z])/g, " ").toLowerCase();
  const FAMILIES: Family[] = [
    {
      format: "typescript", extension: "ts", names: camel, plain: "stageLabel", startsAt: ");", indent: "  ",
      wrappers: {
        "a function": (name, body) => `export function ${name}() {\n${body(1)}\n}\n`,
        "an arrow function": (name, body) => `export const ${name} = () => {\n${body(1)}\n};\n`,
        "a function expression": (name, body) => `export const ${name} = function () {\n${body(1)}\n};\n`,
        "a method": (name, body) => `class Holder {\n  ${name}() {\n${body(2)}\n  }\n}\n`,
        "a getter": (name, body) => `class Holder {\n  get ${name}() {\n${body(2)}\n    return 1;\n  }\n}\n`,
        "a class": (name, body) => `class ${name[0]!.toUpperCase()}${name.slice(1)} {\n  load() {\n${body(2)}\n  }\n}\n`,
        "an object's method": (name, body) => `const handlers = {\n  ${name}() {\n${body(2)}\n  },\n};\n`,
        "an object's arrow member": (name, body) => `const handlers = {\n  ${name}: () => {\n${body(2)}\n  },\n};\n`,
        "a namespace": (name, body) => `namespace ${name} {\n  export function load() {\n${body(2)}\n  }\n}\n`,
        "an if": (name, body) => `if (${name}) {\n${body(1)}\n}\n`,
        "a case label": (name, body) => `switch (kind) {\n  case "${name}": {\n${body(2)}\n  }\n}\n`,
        "a comment above the function": (name, body) => `/** Loads the ${spoken(name)}. */\nexport function load() {\n${body(1)}\n}\n`,
        "a decorator": (name, body) => `@${name}()\nclass Holder {\n  load() {\n${body(2)}\n  }\n}\n`,
        "a nested member of a default export": (name, body) => `export default {\n  ${name}: {\n    load() {\n${body(3)}\n    },\n  },\n};\n`,
        "a call that takes the block": (name, body) => `register("${name}", () => {\n${body(1)}\n});\n`,
        "an async generator": (name, body) => `async function* ${name}() {\n${body(1)}\n}\n`,
        "a static initialiser": (name, body) => `class Holder {\n  static ${name} = (() => {\n${body(2)}\n  })();\n}\n`,
        "an inner function": (name, body) => `function outer() {\n  function ${name}() {\n${body(2)}\n  }\n  return ${name};\n}\n`,
        "a hook's result": (name, body) => `const ${name} = useMemo(() => {\n${body(1)}\n}, []);\n`,
      },
      bodies: {
        "a declaration": (v) => ["log(stage);", `const value = "${v}";`, "use(value);"],
        "an object argument": (v) => ["log(stage);", `use({ id: 1, value: "${v}" });`],
        "a template": (v) => ["log(stage);", `use(\`prefix-\${stage}-${v}\`);`],
        "a list over lines": (v) => ["log(stage);", "const list = [", `  "${v}",`, "];"],
        "a comment": (v) => ["log(stage);", `// ${v}`, "use(stage);"],
        "a ternary": (v) => ["log(stage);", `use(stage ? "${v}" : "");`],
        "an inner arrow": (v) => ["log(stage);", "const inner = () => {", `  use("${v}");`, "};"],
        "a regular expression": (v) => ["log(stage);", `use(stage.replace(/${v}/g, ""));`],
      },
    },
    {
      format: "python", extension: "py", names: snake, plain: "stage_label", startsAt: ")", indent: "    ",
      wrappers: {
        "a function": (name, body) => `def ${name}():\n${body(1)}\n`,
        "a class": (name, body) => `class ${name.split("_").map((word) => word[0]!.toUpperCase() + word.slice(1)).join("")}:\n    def load(self):\n${body(2)}\n`,
        "a method": (name, body) => `class Holder:\n    def ${name}(self):\n${body(2)}\n`,
        "an if": (name, body) => `if ${name}:\n${body(1)}\n`,
        "a with": (name, body) => `with open(${name}) as handle:\n${body(1)}\n`,
        "an inner function": (name, body) => `def outer():\n    def ${name}():\n${body(2)}\n    return ${name}\n`,
        "a comment above the function": (name, body) => `# the ${spoken(name)}\ndef load():\n${body(1)}\n`,
        "an async function": (name, body) => `async def ${name}():\n${body(1)}\n`,
        "a for loop": (name, body) => `for item in ${name}:\n${body(1)}\n`,
      },
      bodies: {
        "an assignment": (v) => ["log(stage)", `value = "${v}"`, "use(value)"],
        "a dict argument": (v) => ["log(stage)", `use({"id": 1, "value": "${v}"})`],
        "an f-string": (v) => ["log(stage)", `use(f"prefix-{stage}-${v}")`],
        "a list over lines": (v) => ["log(stage)", "items = [", `    "${v}",`, "]"],
        "a comment": (v) => ["log(stage)", `# ${v}`, "use(stage)"],
        "a triple-quoted string": (v) => ["log(stage)", `use("""`, v, `""")`],
      },
    },
    {
      format: "java", extension: "java", names: camel, plain: "stageLabel", startsAt: ");", indent: "  ",
      wrappers: {
        "a method": (name, body) => `class Holder {\n  String ${name}() {\n${body(2)}\n    return "";\n  }\n}\n`,
        "a class": (name, body) => `class ${name[0]!.toUpperCase()}${name.slice(1)} {\n  void load() {\n${body(2)}\n  }\n}\n`,
        "an if": (name, body) => `class Holder {\n  void load() {\n    if (${name} != null) {\n${body(3)}\n    }\n  }\n}\n`,
        "an annotation": (name, body) => `class Holder {\n  @Value("${name}")\n  void load() {\n${body(2)}\n  }\n}\n`,
        "a lambda held by a field": (name, body) => `class Holder {\n  Runnable ${name} = () -> {\n${body(2)}\n  };\n}\n`,
        "a comment above the method": (name, body) => `class Holder {\n  /** Loads the ${spoken(name)}. */\n  void load() {\n${body(2)}\n  }\n}\n`,
      },
      bodies: {
        "a declaration": (v) => ["log(stage);", `String value = "${v}";`, "use(value);"],
        "a call argument": (v) => ["log(stage);", `use(1, "${v}");`],
        "a concatenation over lines": (v) => ["log(stage);", `String value = "pre-" +`, `    "${v}";`],
        "a text block": (v) => ["log(stage);", `String value = """`, `    ${v}`, `    """;`],
        "a comment": (v) => ["log(stage);", `// ${v}`, "use(stage);"],
      },
    },
    {
      format: "go", extension: "go", names: camel, plain: "stageLabel", startsAt: ")", indent: "\t",
      wrappers: {
        "a function": (name, body) => `package keys\n\nfunc ${name}() {\n${body(1)}\n}\n`,
        "a method": (name, body) => `package keys\n\nfunc (h *Holder) ${name}() {\n${body(1)}\n}\n`,
        "an if": (name, body) => `package keys\n\nfunc load() {\n\tif ${name} != nil {\n${body(2)}\n\t}\n}\n`,
        "a function literal held by a name": (name, body) => `package keys\n\nvar ${name} = func() {\n${body(1)}\n}\n`,
        "a comment above the function": (name, body) => `package keys\n\n// load returns the ${spoken(name)}.\nfunc load() {\n${body(1)}\n}\n`,
      },
      bodies: {
        "an assignment": (v) => ["log(stage)", `value := "${v}"`, "use(value)"],
        "a struct literal": (v) => ["log(stage)", `use(Options{ID: 1, Value: "${v}"})`],
        "a raw string": (v) => ["log(stage)", "value := `", v, "`", "use(value)"],
        "a comment": (v) => ["log(stage)", `// ${v}`, "use(stage)"],
      },
    },
  ];

  it.each(FAMILIES.map((family) => [family.format, family] as const))("%s: no value prints under a credential's name in either file, and every value prints under an ordinary one", (_format, family) => {
    const printed: string[] = [], withheld: string[] = [], hiddenUnderPlain: string[] = [];
    let serial = 0, cases = 0;
    for (const [wrapperLabel, wrapper] of Object.entries(family.wrappers)) {
      for (const [bodyLabel, lines] of Object.entries(family.bodies)) {
        const value = `Zc${(serial++).toString(36)}q4Wn7Rt2`;
        const body = (depth: number): string => lines(value).map((line) => `${family.indent.repeat(depth)}${line}`).join("\n");
        const placedIn = (first: string, second: string): Placed => {
          const texts = [wrapper(first, body), wrapper(second, body)] as const;
          // The copy: from just after the first statement's differing token to the end of the body's last line.
          const from = texts.map((text) => text.indexOf(family.startsAt, text.indexOf("log(stage")));
          const last = lines(value).at(-1)!;
          const to = texts.map((text) => text.lastIndexOf(last) + last.length);
          const copy = texts[0].slice(from[0]!, to[0]!);
          expect(texts[1].slice(from[1]!, to[1]!)).toBe(copy);
          expect(copy).toContain(value);
          return cloneIn(family.format, family.extension, copy, [texts[0].slice(0, from[0]!), texts[0].slice(to[0]!)], [texts[1].slice(0, from[1]!), texts[1].slice(to[1]!)]);
        };
        for (const name of family.names) {
          for (const [first, second] of [[name, family.plain], [family.plain, name]] as const) {
            cases++;
            const evidence = evidenceIn(placedIn(first, second));
            if (evidence.includes(value)) printed.push(`${wrapperLabel} / ${bodyLabel} / ${first} / ${second}`);
            else if (WITHHELD.test(evidence)) withheld.push(`${wrapperLabel} / ${bodyLabel} / ${first} / ${second}`);
          }
        }
        // The control: the same two files under ordinary names quote the value. The name is what hides it.
        if (!evidenceIn(placedIn(family.plain, `${family.plain}Two`)).includes(value)) hiddenUnderPlain.push(`${wrapperLabel} / ${bodyLabel}`);
      }
    }
    expect(printed).toEqual([]);
    expect(withheld).toEqual([]);
    expect(hiddenUnderPlain).toEqual([]);
    expect(cases).toBe(Object.keys(family.wrappers).length * Object.keys(family.bodies).length * family.names.length * 2);
    expect(cases).toBeGreaterThanOrEqual(240);
  });
});

// GitLab #2430, operator ruling 2026-12-01 ("Hide by path"): a clone in a file whose path names a credential has every
// string, number and comment of its quote hidden, in every format, while the finding and its location still report.
// MEASURED at ee473a208, through jscpdToFindings with the two files: `config/secrets.ts` and `config/secrets.py`
// holding `stripe = "<value>"` printed the value, because `stripe` names nothing. Each of the fifteen formats, from
// either file's path, with the files and without: the OWNERS rows in (h). Several clones in one run: (m).
describe("(r) a file whose path names a credential (GitLab #2430)", () => {
  const TS = `export const stripe = "${V}";\nexport const retries = 3; // per region\nexport const region = load(stage);`;
  const TS_HIDDEN = `export const stripe = [REDACTED]; / export const retries = [REDACTED]; [REDACTED] / export const region = load(stage); ${NOTE_PATH}`;
  const PY = `stripe = "${V}"\nretries = 3  # per region\nregion = load(stage)`;
  const PY_HIDDEN = `stripe = [REDACTED] / retries = [REDACTED]  [REDACTED] / region = load(stage) ${NOTE_PATH}`;
  const at = (format: string, extension: string, copy: string, names: readonly [string, string], around: Around = [""]): Placed => cloneIn(format, extension, copy, around, around, copy, names);

  it("hides the two rows the issue measured, and quotes the same text from files at ordinary paths", () => {
    expect(evidenceIn(at("typescript", "ts", TS, ["config/secrets.ts", "lib/secrets.ts"]))).toBe(TS_HIDDEN);
    expect(evidenceIn(at("python", "py", PY, ["config/secrets.py", "lib/secrets.py"]))).toBe(PY_HIDDEN);
    expect(evidenceAlone(at("python", "py", PY, ["config/secrets.py", "lib/secrets.py"]))).toBe(PY_HIDDEN);
    // The other direction: nothing in the path or the code names a credential, and the text is quoted as written.
    expect(evidenceIn(at("tsx", "tsx", TS, ["src/components/form.tsx", "src/components/panel.tsx"]))).toBe(asWritten(TS));
    expect(evidenceIn(at("typescript", "ts", TS, ["src/components/form.ts", "src/components/panel.ts"]))).toBe(asWritten(TS));
    expect(evidenceIn(at("python", "py", PY, ["src/components/form.py", "src/components/panel.py"]))).toBe(asWritten(PY));
    expect(evidenceAlone(at("python", "py", PY, ["src/components/form.py", "src/components/panel.py"]))).toBe(asWritten(PY));
  });

  it("takes either file's path, the first copy's or the second's", () => {
    expect(evidenceIn(at("typescript", "ts", TS, ["config/secrets.ts", "src/components/form.ts"]))).toBe(TS_HIDDEN);
    expect(evidenceIn(at("typescript", "ts", TS, ["src/components/form.ts", "config/secrets.ts"]))).toBe(TS_HIDDEN);
    expect(evidenceAlone(at("python", "py", PY, ["src/components/form.py", "config/secrets.py"]))).toBe(PY_HIDDEN);
  });

  // The path is read with the vocabulary a name in the code is read with (credentialName), over the whole path: a
  // folder counts as a file name does, and a `key` counts beside its qualifier across the `/`. The second list is the
  // vocabulary's own ordinary words. Both are pinned so a change to the vocabulary shows here as a change to the rule.
  const NAMES_A_CREDENTIAL = [
    "config/secrets.ts", "auth/keys.ts", "lib/api-keys.ts", "src/api/keys.ts", "src/auth/login-form.ts", "app/(auth)/reset-password/page.ts", "server/tokens.ts",
    "internal/credentials/store.ts", "src/Passwords.ts", "pkg/apikey/client.ts", "src/privateKey.ts", "lib/oauth/callback.ts", "pages/api/[apiKeyId].ts",
    "SECRETS/index.ts", "theme/tokens.ts", "lib/api-token.ts", "src/auth/token.service.ts", "lib/api-tokens/store.ts", "src/credentials.ts", "src/token.ts", "lib/auth-token-store.ts", "dialogs/token-create-dialog.ts",
    // 412-R1-1, 412-S1-2: a part that runs `token` into another word still names a credential, tokenization included.
    "pkg/tokenstore.ts", "src/tokencache.ts", "src/tokenprovider.ts", "config/tokenvalues.ts", "internal/tokenstore/memory.ts", "tokenization/vault.ts",
    // 412-S1-1: the bucket and limiter words count inside one path part only, not across a folder.
    "src/tokenbucketsecret.ts", "src/tokenlimiterpassword.ts", "config/tokenbucketcredentials.ts", "src/tokenbucketapikey.ts", "src/TOKENBUCKETSECRET.ts", "src/tokenbucketsecrets/x.ts", "src/tokenlimitertoken.ts", "src/tokenizersecret.ts",
    // 412-R4-1, 412-S4-1: the key qualifier reads what is left of the part's first word, and the plural bucket and limiter words strip too.
    "src/tokenbucketapi_key.ts", "src/tokenlimiterclient-key.ts", "src/tokenbucketsigning_key.ts", "src/tokenbucketprivate.key.ts", "src/tokenbucketaccess_keys.ts",
    "src/tokenbucketssecretvalue.ts", "src/tokenlimitersauthcode.ts", "src/tokenbucketstokenvalue/x.ts",
    // 412-R5-1, 412-S5-1: a `key` reads its qualifier across a part that holds no word, and across a plural start read both ways.
    "client/_/keys.ts", "api/./key.ts", "src/api/_/keys.ts", "config/private/-/key.ts", "api/@/keys.ts", "api//key.ts", "api/(..)/keys.ts",
    "tokenbucketsapi/key.ts", "tokenbucketsprivate/key.ts", "tokenbucketsclient/keys.ts", "tokenlimiterssigning/key.ts", "tokenbucketsaccess/key.ts",
    "lib/api-token-bucket.ts", "config/github-token-bucket.ts", "src/refresh-token-limiter.ts", "lib/api-tokens/limiter.ts", "github-token/bucket.ts", "token/limiter.ts", "pkg/token/limiter.ts",
    // GitLab #2459: the secret words stay credential-named, alone, in a compound, run into a credential word, or beside one.
    "src/secret.ts", "config/secrets.ts", "src/client-secret.ts", "src/secret-key.ts", "src/secret_manager.ts", "src/secretkey.ts", "src/secretsmanager.ts", "src/secretvalue.ts", "src/secreta.ts", "src/secreto.ts", "src/secretum.ts", "src/secretmonger.ts",
    "src/secretary-secret.ts", "src/secretary/password.ts", "src/secretarykey.ts", "src/secretaryapi_key.ts", "src/secretary/api/key.ts", "lib/secretary-token.ts", "src/secretary/secretion/secrets.ts",
  ];
  const NAMES_NONE = [
    "src/components/form.ts", "src/keys.ts", "lib/keyboard.ts", "src/authors/list.ts", "src/authenticated/page.ts", "src/compass.ts", "src/bypass/rules.ts",
    "src/passenger/list.ts", "src/session/store.ts", "lib/crypto/hash.ts",
    // GitLab #2434: a part that only begins with `token`, and compiler passes, name no credential.
    "src/tokenizer.ts", "lib/token-bucket.ts", "lib/token_bucket/refill.ts", "lib/TokenLimiter.ts", "lib/tokenbucket.ts", "src/tokenize.ts", "src/tokenizers/index.ts", "src/Tokenized.ts", "src/tokenizing.ts", "compiler/passes/inline.ts", "src/tokenizer/lexer.ts",
    // GitLab #2459: a part whose first word is an ordinary `secret…` word (the host dictionary's) names no credential.
    "src/secretary.ts", "lib/secretariat/office.ts", "src/Secretaries.ts", "src/secretion.ts", "src/secretive-mode.ts", "lib/secretly.ts", "src/secretary_key.ts", "src/secretaryOfState/page.ts", "src/secretory/gland.ts",
  ];
  // GitLab #2459, 415-S1-1: every word ORDINARY_SECRET_WORD lets through has its own row, quoted as written alone, as a folder, in
  // a capitalised name and with a suffix word, and hidden once a credential word is run into it or beside it. The words kept hidden
  // as on main (the operator's ruling of 2026-12-02, and the two that read as `secret` + `in`) have rows in the next test.
  const ORDINARY_SECRET_WORDS = [
    "secretage", "secretagogue", "secretagogues", "secretarial", "secretarian", "secretarians", "secretariat", "secretariats", "secretariate", "secretariates",
    "secretaries", "secretary", "secretaryship", "secretaryships", "secretion", "secretions", "secretional", "secretionary", "secretitious", "secretive",
    "secretively", "secretiveness", "secretly", "secretness", "secretomotor", "secretor", "secretors", "secretory",
  ];
  const KEPT_HIDDEN_SECRET_WORDS = ["secrete", "secretes", "secreted", "secreting", "secretin", "secretins", "secret", "secrets", "secreta", "secreto", "secretum", "secretmonger"];
  it("quotes each ordinary secret word as written, and hides it once a credential word is with it (GitLab #2459)", () => {
    for (const word of ORDINARY_SECRET_WORDS) {
      const cap = word[0]!.toUpperCase() + word.slice(1);
      for (const name of [`src/${word}.ts`, `lib/${word}/office.ts`, `src/${cap}.ts`, `src/${word}-page.ts`, `src/${word}.config.ts`]) {
        expect([name, evidenceIn(at("typescript", "ts", TS, [name, "src/components/form.ts"]))]).toEqual([name, asWritten(TS)]);
        expect([name, evidenceIn(at("typescript", "ts", TS, ["src/components/form.ts", name]))]).toEqual([name, asWritten(TS)]);
        expect([name, credentialPathName(name)]).toEqual([name, false]);
      }
      for (const name of [`src/${word}password.ts`, `src/${word}-secret.ts`, `src/${word}_token.ts`, `lib/${word}/secrets.ts`, `src/${word}apikey.ts`, `src/${word}key.ts`]) {
        expect([name, evidenceIn(at("typescript", "ts", TS, [name, "src/components/form.ts"]))]).toEqual([name, TS_HIDDEN]);
      }
    }
  });
  it("keeps the words one letter from a credential spelling hidden, bare and run into a credential word (GitLab #2459)", () => {
    for (const word of KEPT_HIDDEN_SECRET_WORDS) {
      for (const name of [`src/${word}.ts`, `lib/${word}_store.ts`, `${word}.config.ts`, `lib/${word}/office.ts`, `src/${word}password.ts`, `src/${word}-secret.ts`, `src/${word}key.ts`]) {
        expect([name, evidenceIn(at("typescript", "ts", TS, [name, "src/components/form.ts"]))]).toEqual([name, TS_HIDDEN]);
      }
    }
  });
  it("reads the path with the vocabulary a name in the code is read with", () => {
    for (const name of NAMES_A_CREDENTIAL) {
      expect([name, evidenceIn(at("typescript", "ts", TS, [name, "src/components/form.ts"]))]).toEqual([name, TS_HIDDEN]);
      expect([name, evidenceIn(at("typescript", "ts", TS, ["src/components/form.ts", name]))]).toEqual([name, TS_HIDDEN]);
    }
    for (const name of NAMES_NONE) expect([name, evidenceIn(at("typescript", "ts", TS, [name, "src/components/form.ts"]))]).toEqual([name, asWritten(TS)]);
  });

  // 412-R6-1: a path of thousands of parts is legal on Linux. The rule used to recurse once per part and throw at about 2,500, and
  // a throw in credentialFilesInTarget turned the skipped-file hiding off for the whole target. It must give main's answer, and its
  // work is counted (parts read plus readings tested), not timed (GitLab #1715).
  it.each<[string, string, boolean]>([
    ["about 4,000 backslash parts, with a key's qualifier before and the key after", `api${"\\".repeat(4000)}key.ts`, true],
    ["about 4,000 backslash parts and no credential word", `a${"\\".repeat(4000)}b.ts`, false],
    ["six plural token-bucket parts above about 2,000 one-letter parts, with a key's qualifier and key at the end", `${"tokenbucketsx/".repeat(6)}${"a/".repeat(2000)}api/key.ts`, true],
    // Main hides every `token` prefix, so this is the one row where the #2434 words print and main's answer is true.
    ["six plural token-bucket parts above about 2,000 one-letter parts and no credential word", `${"tokenbucketsx/".repeat(6)}${"a/".repeat(2000)}b.ts`, false],
    ["seven plural token-bucket parts, read as main reads the path", `${"tokenbucketsx/".repeat(7)}api/key.ts`, true],
  ])("answers main's answer for %s, without recursion", (_what, path, expected) => {
    const meter = { steps: 0 };
    expect(credentialPathName(path, meter)).toBe(expected);
    expect(credentialName(path)).toBe(expected || path.startsWith("tokenbucketsx/"));
    // Parts read once each, and at most 2^6 readings tested.
    expect(meter.steps).toBeGreaterThan(0);
    expect(meter.steps).toBeLessThanOrEqual(path.split(/[\\/]/).length + 64);
  });

  // GitLab #2488: a dotenv-style JSON file is credential-named for the files jscpd did not compare, and the path rule itself
  // (credentialPathName) still answers as before for it.
  it.each<[string, boolean]>([
    [".env.json", true], [".env.local.json", true], ["config/.env.production.json", true], ["a\\.env.test.json", true], [".ENV.JSON", true],
    [".env", false], [".env.local", false], ["env.json", false], ["my.env.json", false], [".env.json5", false], [".envrc.json", false], ["config/settings.json", false],
  ])("reads %s as a credential-named file not compared: %s", (path, expected) => {
    expect(credentialFileName(path)).toBe(expected);
    expect(credentialPathName(path)).toBe(false);
  });
  it("still reads a path that names a credential as credential-named", () => {
    for (const path of ["config/secrets.json", "secrets.json", "credentials.json", "auth/keys.ts"]) expect([path, credentialFileName(path)]).toEqual([path, true]);
  });

  it("hides every literal for the path alone, and says so once, whatever the statements name", () => {
    // A statement that names a credential, markup text, a template's pieces (each with its `${` or `}`) and a regular
    // expression: all hidden, one reason given.
    const mixed = `export const signingKey = "${V}";\nexport const hint = <p title="KEPT">Plain text {count} more</p>;\nexport const url = \`https://x.example/\${stage}/v2\`;\nexport const pattern = /KEPT+/g;`;
    expect(evidenceIn(at("tsx", "tsx", mixed, ["src/auth/Panel.tsx", "lib/Panel.tsx"])))
      .toBe(`export const signingKey = [REDACTED]; / export const hint = <p title=[REDACTED]>[REDACTED] {count} [REDACTED]</p>; / export const url = [REDACTED]stage[REDACTED]; / export const pattern = [REDACTED]; ${NOTE_PATH}`);
    // Nothing to hide: the quote is as written, with no note.
    expect(evidenceIn(at("typescript", "ts", "export const region = load(stage);\nexport const zone = pick(region);", ["config/secrets.ts", "lib/secrets.ts"]))).toBe("export const region = load(stage); / export const zone = pick(region);");
  });

  it("still reports the finding, its two files and its line ranges", () => {
    const hidden = at("typescript", "ts", TS, ["config/secrets.ts", "lib/secrets.ts"]);
    const quoted = at("typescript", "ts", TS, ["src/components/form.ts", "src/components/panel.ts"]);
    const [byPath] = jscpdToFindings(reportOf([hidden.duplicate]), reading(hidden.files));
    const [plain] = jscpdToFindings(reportOf([quoted.duplicate]), reading(quoted.files));
    expect(byPath!.location).toBe("config/secrets.ts:1-3 ↔ lib/secrets.ts:1-3");
    expect(plain!.location).toBe("src/components/form.ts:1-3 ↔ src/components/panel.ts:1-3");
    expect(byPath!.title).toBe(plain!.title.replace("src/components/form.ts", "config/secrets.ts").replace("src/components/panel.ts", "lib/secrets.ts"));
    expect(byPath!.title).toMatch(/^Duplicated code/);
    expect({ ...byPath, title: "", location: "", evidence: "" }).toEqual({ ...plain, title: "", location: "", evidence: "" });
  });

  it("leaves a quote that is withheld withheld, and a format that quotes no text unquoted", () => {
    const names = (extension: string): [string, string] => [`config/secrets.${extension}`, `lib/secrets.${extension}`];
    // A file the parser does not read through, and a copy that starts inside a string this report reads as one piece.
    expect(evidenceIn(at("typescript", "ts", TS, names("ts"), ["const broken = (;\n"]))).toBe(notQuoted("typescript", FILE_SYNTAX));
    expect(evidenceIn(at("python", "py", `}/hook?passphrase=${V}"""\nk = "KEPT"`, names("py"), ['u = f"""x {host']))).toBe(notQuoted("python", PARTIAL_LITERAL));
    for (const [format, extension] of [["yaml", "yaml"], ["ruby", "rb"], ["markup", "html"]] as const) {
      const evidence = evidenceIn(at(format, extension, `stripe: ${V}`, names(extension)));
      expect(evidence).toMatch(WITHHELD);
      expect(evidence).not.toContain(V);
    }
  });
});

describe("(p) which files are read whole (GitLab #2400)", () => {
  const jscpd = realpathSync(join(dirname(fileURLToPath(import.meta.url)), "..", "node_modules", "jscpd", "package.json"));
  const { FORMATS } = createRequire(createRequire(jscpd).resolve("@jscpd/finder"))("@jscpd/tokenizer") as { FORMATS: Record<string, { exts: string[] }> };
  const READ = ["javascript", "jsx", "typescript", "tsx", "python", "go", "java", "kotlin", "csharp", "rust", "c", "cpp", "c-header", "cpp-header", "clojure", "dart", "solidity", "apex"];
  // A list under a credential's name, with the copy starting at its first member: judged alone, the member is hidden as
  // part of an opening statement; read in its file, as part of a statement that names a credential.
  const sample = (format: string): [above: string, copy: string, below: string] => format === "clojure"
    ? [`(def signing-key [\n  `, `"${V}"\n  "x"`, `])\n`] : [`signingKey = [\n  `, `"${V}",\n  "x"`, `]\n`];
  const readWhole = (format: string, extension: string): boolean => {
    const [above, copy, below] = sample(format);
    const placed = cloneIn(format, extension, copy, [above, below]);
    const evidence = evidenceIn(placed);
    expect(evidence).not.toContain(V);
    if (evidence.endsWith(NOTE_IN_FILES)) return true;
    expect(evidence).toBe(evidenceAlone(placed));
    return false;
  };

  it("reads a file whole under exactly the extensions jscpd files under its format, the two data extensions aside", () => {
    const DATA = ["edn", "z80"];
    for (const format of READ) {
      const native = FORMATS[format]!.exts;
      expect(native.length).toBeGreaterThan(0);
      for (const extension of native) expect([format, extension, readWhole(format, extension)]).toEqual([format, extension, !DATA.includes(extension)]);
      expect(readWhole(format, native[0]!.toUpperCase())).toBe(true);
      // Under any other name the file reached its format some other way (the client's own formatsExts, a block of code
      // in a document), and the copy is judged alone.
      const foreign = [...new Set(READ.filter((other) => other !== format).flatMap((other) => FORMATS[other]!.exts))];
      for (const extension of [...foreign, "md", "html", "vue", "txt", ""]) expect([format, extension, readWhole(format, extension)]).toEqual([format, extension, false]);
    }
  });
});

// GitLab #2457, #2464: the walk over the tokens jscpd compared. Here the caller's reading of a file is a small stand-in
// tokenizer (words, numbers, double-quoted strings and single marks, white space left out, as jscpd's default mode does),
// so each row says exactly which tokens "jscpd" compared; src/quality-scan.test.ts runs the reviews' shapes through real
// jscpd and its own tokenizer.
describe("(s) two copies are matched on the tokens jscpd compared (GitLab #2457, #2464)", () => {
  type Compared = NonNullable<CloneSource["compared"]>;
  type How = Parameters<Compared>[2];
  const NOTE_UNPAIRED = "(Hidden as [REDACTED] in this quote: each string, number and comment past the point where this report's reading of the two copies stops matching, in either copy, or matched to one there, because this report did not have the duplication engine's own reading of these files, or that reading agreed on fewer tokens than the engine's frame, to tell which value of the other copy each one stands for (no credential name was found for them).)";
  const NOTE_UNPAIRED_SHARED = "(Hidden as [REDACTED] in this quote: each string, number and comment that is, or is matched directly or through other clones to, one that this report hides for another clone, past the point where this report's reading of that clone's two copies stops matching, a reading the duplication engine's own did not confirm (no credential name was found for them).)";
  const HOW: How = { mode: "mild", ignoreCase: false, minTokens: 3, ignorePattern: [] };
  /** The stand-in: `numbers` says what becomes of a number ("kept", "dropped" as an ignored token is, or filed under another format). */
  const tokensOf = (numbers: "kept" | "dropped" | "other-format" = "kept", shift = 0): Compared & { calls: string[] } => {
    const calls: string[] = [];
    const read: Compared = (name, text) => {
      calls.push(name);
      return [...text.matchAll(/"[^"\n]*"|[A-Za-z_$][\w$]*|\d+|[^\s\w]/g)]
        .filter((match) => numbers !== "dropped" || !/^\d/.test(match[0]))
        .map((match) => ({ type: "token", value: match[0], format: numbers === "other-format" && /^\d/.test(match[0]) ? "embedded" : "typescript", range: [match.index + shift, match.index + shift + match[0].length] as const }));
    };
    return Object.assign(read, { calls });
  };
  const withReading = (files: ReadonlyMap<string, string>, compared?: Compared): CloneSource => Object.assign(reading(files), compared === undefined ? {} : { compared });
  const comparedAs = (duplicate: Duplicate, how: How | undefined): Duplicate => (how === undefined ? duplicate : { ...duplicate, compared: how });
  const evidenceWith = (placed: Placed, how: How | undefined, compared?: Compared): string => jscpdToFindings(reportOf([comparedAs(placed.duplicate, how)]), withReading(placed.files, compared))[0]!.evidence;
  const named = `function getSigningKey() {\n  `, plain = `function getLabel() {\n  `;

  // The two copies differ in a number that the stand-in leaves out, as jscpd leaves out an ignored region: this module's
  // own walk stops there, and jscpd's does not.
  const skipped = cloneIn("typescript", "ts", `log(11);\n  const one = "${V}";\n  run(one);\n}`, [plain], [named], `log(98);\n  const one = "${V}";\n  run(one);\n}`);
  const SHOWN = `log(11); /   const one = "${V}"; /   run(one); / }`;
  // GitLab #2516: 11 lies between two tokens jscpd compared and touches neither, and the other copy's 98 there is in a
  // statement under getSigningKey(), so it is hidden as named too.
  const BY_NAME = `log([REDACTED]); /   const one = [REDACTED]; /   run(one); / } ${NOTE_IN_FILES}`;
  const REST_HIDDEN = `log([REDACTED]); /   const one = [REDACTED]; /   run(one); / } ${NOTE_UNPAIRED}`;

  it("carries the other copy's credential name past a token jscpd left out, where this module's own walk stops", () => {
    // Before: the walk stops at 11 against 98 and the value prints, and so it still does for a clone that names no comparison.
    expect(evidenceWith(skipped, undefined, tokensOf("dropped"))).toBe(SHOWN);
    expect(evidenceWith(skipped, HOW, tokensOf("dropped"))).toBe(BY_NAME);
    // A token jscpd files under another format (code inside markup) is in another comparison, so it is left out too.
    expect(evidenceWith(skipped, HOW, tokensOf("other-format"))).toBe(BY_NAME);
  });

  it("compares letter case as the client's ignoreCase says", () => {
    const cased = cloneIn("typescript", "ts", `log(11);\n  const one = "${V}";\n  run(one);\n}`, [plain], [named], `LOG(98);\n  const one = "${V}";\n  RUN(one);\n}`);
    expect(evidenceWith(cased, { ...HOW, ignoreCase: true }, tokensOf("dropped"))).toBe(BY_NAME);
    expect(evidenceWith(cased, HOW, tokensOf("dropped"))).toBe(REST_HIDDEN);
  });

  it.each<[string, How, Compared | undefined]>([
    ["the walk agrees on fewer tokens than the frame jscpd found the two starts by", HOW, tokensOf("kept")],
    ["the caller has no reading of the files", HOW, () => undefined],
    ["the caller reads no file that way", HOW, undefined],
    ["no token of the reading starts where the copy starts", HOW, tokensOf("dropped", 1)],
  ])("hides the rest of the copy, under a sentence that names no credential, when %s", (_what, how, compared) => {
    expect(evidenceWith(skipped, how, compared)).toBe(REST_HIDDEN);
  });

  it("hides the rest of the copy when the walk is shorter than the frame jscpd asks for, and keeps the names it did carry", () => {
    // Every token of the stand-in matches, 13 of them, where jscpd would have matched 500 from these starts: the tokens
    // are not jscpd's. What the walk joined still hides (it can only add), and the rest is hidden as well.
    const both = `${NOTE_IN_FILES.slice(0, -2)}; and ${NOTE_UNPAIRED.slice("(Hidden as [REDACTED] in this quote: ".length)}`;
    expect(evidenceWith(skipped, { ...HOW, minTokens: 500 }, tokensOf("dropped"))).toBe(`log([REDACTED]); /   const one = [REDACTED]; /   run(one); / } ${both}`);
  });

  it("keeps one reading of a file: a clone compared under other settings has none, and its rest is hidden", () => {
    const other = cloneIn("typescript", "ts", `note(22);\n  const two = "${V}";\n  halt(two);\n}`, [`${plain}log(11);\n}\nfunction getTitle() {\n  `], [`${named}log(98);\n}\nfunction getSecretKey() {\n  `], `note(77);\n  const two = "${V}";\n  halt(two);\n}`);
    const at = (name: string, text: string) => { const file = other.files.get(name)!, offset = file.indexOf(text); return { name, start: placeOf(file, offset).line, end: placeOf(file, offset).line + 1, startLoc: placeOf(file, offset) }; };
    const lead: Duplicate = { format: "typescript", lines: 12, tokens: 90, fragment: "log(11);\n}", firstFile: at("src/a.ts", "log(11);"), secondFile: at("lib/b.ts", "log(98);") };
    const run = (second: How): { evidence: string[]; calls: string[] } => {
      const compared = tokensOf("dropped");
      const evidence = jscpdToFindings(reportOf([{ ...lead, compared: HOW }, { ...other.duplicate, compared: second }]), withReading(other.files, compared)).map((finding) => finding.evidence);
      return { evidence, calls: compared.calls };
    };
    const same = run({ ...HOW });
    expect(same.calls).toEqual(["src/a.ts", "lib/b.ts"]);
    expect(same.evidence).toEqual([`log([REDACTED]); / } ${NOTE_IN_FILES}`, `note([REDACTED]); /   const two = [REDACTED]; /   halt(two); / } ${NOTE_IN_FILES}`]);
    const differing = run({ ...HOW, mode: "weak" });
    expect(differing.calls).toEqual(["src/a.ts", "lib/b.ts"]);
    expect(differing.evidence).toEqual([`log([REDACTED]); / } ${NOTE_IN_FILES}`, `note([REDACTED]); /   const two = [REDACTED]; /   halt(two); / } ${NOTE_UNPAIRED}`]);
  });

  it("hides a literal jscpd compared with nothing when its statement is hidden for the other copy's credential name", () => {
    // The clone ends on the value: the other copy has one more argument before it, so jscpd compared the value with nothing.
    const copy = `log(stage);\n  const one = join("alpha", "${V}"`;
    const added = cloneIn("typescript", "ts", copy, [plain, ");\n}\n"], [named, ");\n}\n"], `log(stage);\n  const one = join("alpha", pad, "${V}"`);
    expect(evidenceWith(added, undefined, tokensOf())).toBe(`log(stage); /   const one = join([REDACTED], "${V}" ${NOTE_IN_FILES}`);
    expect(evidenceWith(added, HOW, tokensOf())).toBe(`log(stage); /   const one = join([REDACTED], [REDACTED] ${NOTE_IN_FILES}`);
    // A literal of another statement keeps its own judgement.
    const next = cloneIn("typescript", "ts", `const one = join("alpha");\n  const two = "${V}"`, [plain, ";\n}\n"], [named, ";\n}\n"], `const one = join("alpha");\n  const two = pad`);
    expect(evidenceWith(next, HOW, tokensOf())).toBe(`const one = join([REDACTED]); /   const two = "${V}" ${NOTE_IN_FILES}`);
  });

  // 412-S1-3 (X1, X2): the rest of a copy was hidden in the one clone whose walk stopped, and another clone of the same
  // lines, whose copies agree throughout, printed the value. Three files, every order of the clones and of their copies.
  it("hides the rest of a copy in every clone that quotes those lines, in every order", () => {
    const body = (n: number): string => `log(stage);\n  mark(${n});\n  const one = "${V}";\n  run(one);\n}`;
    const stopped = cloneIn("typescript", "ts", body(11), [plain], [named], body(98), ["src/a.ts", "lib/b.ts"]);
    const agreeing = cloneIn("typescript", "ts", body(11), [plain], [`function getTitle() {\n  `], body(11), ["src/a.ts", "lib/c.ts"]);
    const turned: Duplicate = { ...agreeing.duplicate, firstFile: agreeing.duplicate.secondFile, secondFile: agreeing.duplicate.firstFile };
    const files = new Map([...stopped.files, ...agreeing.files]);
    const hiddenRest = `log(stage); /   mark([REDACTED]); /   const one = [REDACTED]; /   run(one); / } ${NOTE_UNPAIRED}`;
    // 435-R1-1: the agreeing clone's own copies never stop matching, so its note says the hide came from another clone.
    const hiddenShared = `log(stage); /   mark([REDACTED]); /   const one = [REDACTED]; /   run(one); / } ${NOTE_UNPAIRED_SHARED}`;
    const shown = `log(stage); /   mark(11); /   const one = "${V}"; /   run(one); / }`;
    for (const second of [agreeing.duplicate, turned]) {
      for (const order of [[stopped.duplicate, second], [second, stopped.duplicate]]) {
        const clones = order.map((duplicate) => comparedAs(duplicate, HOW));
        expect(jscpdToFindings(reportOf(clones), withReading(files)).map((finding) => finding.evidence)).toEqual(order.map((duplicate) => duplicate === stopped.duplicate ? hiddenRest : hiddenShared));
        // With jscpd's tokens to walk, 11 and 98 are compared and differ: the copies part there, and the quoted file judges the rest.
        expect(jscpdToFindings(reportOf(clones), withReading(files, tokensOf())).map((finding) => finding.evidence)).toEqual([shown, shown]);
        // #2509: a report that does not list the files jscpd compared gives no sure way to say the rest was looked for
        // everywhere, so the rest is hidden, and the note says the copy was not checked for a credential name.
        const unlisted = { ...reportOf(clones), statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } } };
        const evidence = jscpdToFindings(unlisted, withReading(files, tokensOf())).map((finding) => finding.evidence);
        for (const text of evidence) expect(text).not.toContain(V);
        expect(evidence[order.indexOf(stopped.duplicate)]).toContain("did not search every file the duplication engine compared for that copy");
      }
    }
  });

  describe("the work", () => {
    const unit = "call([\"a\", { b: 'c' }], `d ${e / 2}`); // f\n", copy = `const password = "${V}";\n  run(one, two, three);`;
    const stepsFor = (length: number, clones = 1): { steps: number; calls: number } => {
      const placed = cloneIn("typescript", "ts", copy, [unit.repeat(Math.ceil(length / unit.length))]);
      const meter = { steps: 0 }, compared = tokensOf();
      const quotes = quoteClones(Array.from({ length: clones }, () => comparedAs(placed.duplicate, HOW)), withReading(placed.files, compared), meter);
      for (const quote of quotes) expect(quote!.text).toBe(copy.replace(`"${V}"`, "[REDACTED]"));
      return { steps: meter.steps, calls: compared.calls.length };
    };
    it("grows in step with the files: twice the file is at most twice the work", () => {
      const small = stepsFor(60_000).steps, large = stepsFor(120_000).steps;
      expect(large).toBeLessThanOrEqual(2 * small + 64);
    });
    it("asks for jscpd's tokens of a file once, however many clones name it", () => {
      const one = stepsFor(120_000), fifty = stepsFor(120_000, 50);
      expect([one.calls, fifty.calls]).toEqual([2, 2]);
      expect(fifty.steps).toBeLessThan(one.steps + 50 * 8 * copy.length);
    });
  });
});

// GitLab #2431 (operator ruling 2026-12-10): a Python decorator that names a credential owns the function or class
// below it, as a Java annotation and a TypeScript decorator do. The copy and the decorator are placed three ways:
// the decorator above a copy that starts inside the body, the decorator inside the copy, and a copy judged alone.
describe("(r) a Python decorator that names a credential owns what it decorates (GitLab #2431)", () => {
  const tail = `\n\nk = "KEPT"`;
  const body = `log(stage)\n    return "${V}"${tail}`;
  const inFiles = (copy: string, first: string, second = first): string => evidenceIn(cloneIn("python", "py", copy, [first], [second]));
  const hidden = (evidence: string): void => {
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    expect(evidence).toContain("KEPT");
  };

  it("hides the value when the decorator is above a copy that starts inside the body, from either file", () => {
    const named = `@signing_key\ndef load():\n    `, plain = `@route\ndef load():\n    `;
    for (const [first, second] of [[named, named], [named, plain], [plain, named]] as const) hidden(inFiles(body, first, second));
    // The issue's first row: the copy starts at the `)` that closes a call in the body.
    for (const [first, second] of [[named, named], [named, plain], [plain, named]] as const) {
      hidden(inFiles(`)\n    return "${V}"${tail}`, `${first}log(stage`, `${second}log(stage`));
    }
  });

  it("hides the value when the decorator is inside the copy, with the files read and judged alone", () => {
    const copy = `@signing_key\ndef load():\n    log(stage)\n    return "${V}"${tail}`;
    hidden(inFiles(copy, ""));
    const alone = evidenceAlone(cloneIn("python", "py", copy, [""]));
    hidden(alone);
    expect(alone).toBe(`@signing_key / def load(): /     log(stage) /     return [REDACTED] /  / k = "KEPT" ${NOTE_NAMED}`);
  });

  it("keeps what main did for a copy that starts inside the body when its files are not readable", () => {
    // The decorator is above the copy and nothing reads it: the value prints, as it did before this change.
    const evidence = evidenceAlone(cloneIn("python", "py", `)\n    return "${V}"${tail}`, [`@signing_key\ndef load():\n    log(stage`]));
    expect(evidence).toContain(V);
  });

  const SHAPES: Array<[string, string]> = [
    ["a decorator with arguments over several lines", `@with_api_key(\n    scope="s",\n    retries=3,\n)\ndef load():\n    log(stage)\n    return "${V}"${tail}`],
    ["stacked decorators, the name in the middle", `@route("/load")\n@signing_key\n@cache\ndef load():\n    log(stage)\n    return "${V}"${tail}`],
    ["stacked decorators, the name first", `@signing_key\n@route("/load")\nasync def load():\n    log(stage)\n    return "${V}"${tail}`],
    ["a class decorator", `@signing_key\nclass Loader:\n    stage = load()\n    value = "${V}"${tail}`],
    ["a decorated method of a class", `class Loader:\n    @signing_key\n    def load(self):\n        log(stage)\n        return "${V}"${tail}`],
    ["a decorator with a trailing comment", `@signing_key  # protects the loader\ndef load():\n    log(stage)\n    return "${V}"${tail}`],
    ["a decorator over a nested function", `def outer():\n    @signing_key\n    def inner():\n        return "${V}"\n    return inner${tail}`],
  ];
  it.each(SHAPES)("%s: hidden in the files and judged alone", (_label, copy) => {
    hidden(inFiles(copy, ""));
    hidden(evidenceAlone(cloneIn("python", "py", copy, [""])));
  });

  it("changes nothing when no decorator names a credential", () => {
    for (const copy of [
      `@route("/load")\ndef load():\n    log(stage)\n    return "${V}"${tail}`,
      `@login_required\n@cache(ttl=3)\nclass Loader:\n    stage = load()\n    value = "${V}"${tail}`,
      `@property\ndef load(self):\n    return "${V}"${tail}`,
    ]) {
      expect(inFiles(copy, "")).toBe(asWritten(copy));
      expect(evidenceAlone(cloneIn("python", "py", copy, [""]))).toBe(asWritten(copy));
    }
  });

  // Units that share one run: the alias a decorator leaves is the next statement's alone. Before and after a decorated
  // function, other functions keep their values; two decorated declarations each hide their own.
  it("hides only the declaration below the decorator, in either order, with several units in one run", () => {
    const named = `@signing_key\ndef a():\n    return "${V}1"\n`, plain = `def b():\n    return "KEPT1"\n`, other = `@route\ndef c():\n    return "KEPT2"\n`;
    const second = `@api_token\nclass D:\n    value = "${V}2"\n`;
    for (const units of [[named, plain, other], [plain, named, other], [other, plain, named], [named, second, plain, other], [plain, second, other, named]]) {
      const copy = units.join("\n").trimEnd();
      const evidence = inFiles(copy, "");
      expect(evidence).not.toMatch(WITHHELD);
      expect(evidence).not.toContain(V);
      expect(evidence).toContain("KEPT1");
      expect(evidence).toContain("KEPT2");
      expect(evidenceAlone(cloneIn("python", "py", copy, [""]))).toBe(evidence.replace(NOTE_IN_FILES, NOTE_NAMED));
    }
  });
});

// GitLab #2401 (operator ruling 2026-12-10): previews for dart, solidity and apex. The generated grid and the
// corpus above hold the volume; these rows are the lexical rules each format adds, written as one value hidden and one
// neighbour kept, where reading the rule wrongly either withholds the quote or prints the value.
describe("(t) the lexical rules of dart, solidity and apex (GitLab #2401)", () => {
  const ROWS: Array<[string, string, string]> = [
    ["dart: a raw string ends at its first quote, a backslash before it included", "dart", `final path = r'C:\\';\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a raw triple-quoted string holds a backslash and a quote", "dart", `final re = r'''\\' and "'''; final password = '${V}';\nfinal k = "KEPT";`],
    ["dart: a hole holds a string of the other kind with the quote mark in it", "dart", `final x = '\${a ? "'" : ""}';\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a hole holds a nested hole", "dart", `final x = 'a \${b('\${c}')} d';\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: an escaped dollar opens no hole", "dart", `final x = '\\\${not a hole';\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a triple-quoted string over lines with a hole", "dart", `final t = '''\n  \${user.name} said "hi"\n''';\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a block comment nests", "dart", `/* outer /* inner */ "x" */\nfinal a = 1;\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a doc comment and an annotation", "dart", `/// The \${name}.\n@override\nfinal password = "${V}";\nfinal k = "KEPT";`],
    ["dart: a value under a credential's name on a getter", "dart", `String get apiKey => '${V}';\nfinal k = "KEPT";`],
    ["solidity: a hex and a unicode literal", "solidity", `bytes constant signingKey = hex"${V}";\nstring constant passphrase = unicode"${V}2";\nstring constant k = "KEPT";`],
    ["solidity: a single-quoted string and a natspec comment", "solidity", `/// @dev the secret\nstring private secret = '${V}';\nstring constant k = 'KEPT';`],
    ["apex: a single-quoted string with an escaped quote", "apex", `String password = 'it\\'s ${V}';\nString k = 'KEPT';`],
    ["apex: a SOQL query in brackets under a credential's name", "apex", `List<Account> secrets = [SELECT Id FROM Account WHERE Token__c = '${V}'];\nString k = 'KEPT';`],
  ];
  it.each(ROWS)("%s", (_label, format, fragment) => {
    const evidence = evidenceOf(format, fragment);
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    expect(evidence).toContain("[REDACTED]");
    expect(evidence).toContain("KEPT");
    // The same text in a file TypeScript's parser is not asked about: read whole, in the format's own extension.
    const extension = { dart: "dart", solidity: "sol", apex: "cls" }[format]!;
    const inFile = evidenceIn(cloneIn(format, extension, fragment, [""]));
    expect(inFile).not.toMatch(WITHHELD);
    expect(inFile).not.toContain(V);
    expect(inFile).toContain("KEPT");
  });

  it("does not hide a string no statement names a credential for", () => {
    expect(evidenceOf("dart", `final label = r'C:\\';\nfinal other = '\${a}';`)).toBe(`final label = r'C:\\'; / final other = '\${a}';`);
    expect(evidenceOf("solidity", `string constant label = unicode"Sign in";`)).toBe(`string constant label = unicode"Sign in";`);
    expect(evidenceOf("apex", `String label = 'Sign in';`)).toBe(`String label = 'Sign in';`);
  });

  it("withholds a Dart quote whose comment closes twice, and a Solidity string that does not close", () => {
    expect(evidenceOf("dart", `*/ final password = "${V}";`)).toMatch(WITHHELD);
    expect(evidenceOf("solidity", `string constant password = "${V};\nstring constant k = "KEPT";`)).toMatch(WITHHELD);
  });

  it("leaves flow and n4js unquoted, with the sentence for source code this report does not read", () => {
    for (const format of ["flow", "n4js"]) expect(evidenceOf(format, `const password = "${V}";`)).toMatch(/^The cloned text is not quoted \(format: (flow|n4js)\): this is source code in a language/);
  });
});

// GitLab #2401, round 1 (37-R1-2, 37-S1-1): Apex keywords are case-insensitive, so every keyword the walk compares a word
// with is read in lower case for Apex: TAIL_WORD (an opening statement), CONTINUES (after a block's `}`), `new`, and the
// `case` and `default` labels. One row per set, each in an upper-case and a mixed-case spelling, alone and in the files.
describe("(u) Apex keywords are read in any case (GitLab #2401)", () => {
  const spell = (copy: string, word: string, style: "lower" | "upper" | "mixed"): string =>
    copy.replace(new RegExp(`\\b${word}\\b`, "g"), style === "lower" ? word : style === "upper" ? word.toUpperCase() : word[0]!.toUpperCase() + word.slice(1));
  const SETS: Array<[string, string, string]> = [
    ["TAIL_WORD: an opening statement that starts with a keyword", "return", `return '${V}';\n}\nInteger k = 1;`],
    ["`new`: an object initialiser", "new", `Map<String,String> m = new Map<String,String>{'name' => 'api_key', 'value' => '${V}'};\nInteger k = 1;`],
    ["CONTINUES: an `else` after a block's `}` and a line end", "else", `if (apiKey == null) {\n  a = 1;\n}\nelse {\n  b = '${V}';\n}\nInteger k = 1;`],
    ["CONTINUES: a `catch` after a block's `}` and a line end", "catch", `try (apiKey = open()) {\n  a = 1;\n}\ncatch (Exception e) {\n  b = '${V}';\n}\nInteger k = 1;`],
    ["CONTINUES: a `finally` after a block's `}` and a line end", "finally", `try (apiKey = open()) {\n  a = 1;\n}\nfinally {\n  b = '${V}';\n}\nInteger k = 1;`],
    ["`case` label: the statements of an arm", "case", `case 'api_key': foo(); x = '${V}';\nInteger k = 1;`],
    ["`default` label: the statements of an arm", "default", `default: apiKey = 1; x = '${V}';\nInteger k = 1;`],
  ];
  it.each(SETS)("%s", (_label, word, copy) => {
    for (const style of ["lower", "upper", "mixed"] as const) {
      const text = spell(copy, word, style);
      if (style !== "lower") expect(text).not.toBe(copy);
      const alone = evidenceOf("apex", text);
      expect(alone).not.toMatch(WITHHELD);
      expect(alone).not.toContain(V);
      // The copy of the first row starts inside a method, so its file opens one.
      const inFile = evidenceIn(cloneIn("apex", "cls", text, [word === "return" ? "Integer getApiKey() {\n  " : ""]));
      expect(inFile).not.toMatch(WITHHELD);
      expect(inFile).not.toContain(V);
    }
  });
});

// GitLab #2401, round 1 (37-R1-1, 37-S1-2). MEASURED 2026-12-10 with @jscpd/tokenizer 4.2.6: it splits a one-line Dart
// string that holds a same-quote string in a `${}` hole at every quote, honours a backslash inside a raw `r'...'`
// string, and ends a nested block comment at its first `*/`. A copy can therefore start inside what Dart reads as one
// string or comment, and the copied text alone does not say so; a Dart copy is read from its files, where such a start is
// a partial literal. solidity and apex were measured against the same tokenizer on 40 strings, comments and escapes
// and agree with their lexers, apart from apex's SOQL token (block (w)).
describe("(v) Dart is quoted from its files, never from the copied text alone (GitLab #2401)", () => {
  const TEXT_ONLY = "this is source code in a language where the duplication engine can start a copy inside a string or comment that the language reads as one piece, and without the files this report has no sure way to tell whether this copy starts inside one";
  // [what the start is, the lines above the copy, the copy]
  const STARTS: Array<[string, string, string]> = [
    ["a string inside the hole of a one-line string", `final a = 'Bearer \${prod ? '`, `${V}' : 'dev'}';\nfinal other = 1;`],
    ["a raw string that jscpd ends at an escaped quote", `final p = r'\\' + '`, `${V}'; var b = 'x`],
    ["a nested block comment that jscpd ends at its first closer", `/* outer /* inner */ `, `password = '${V}'; /* tail`],
  ];
  it.each(STARTS)("%s", (_label, above, copy) => {
    expect(quoteCodeClone(copy, "dart")).toEqual({ withheld: "text-only-format", named: -1, headless: -1 });
    expect(evidenceAlone(cloneIn("dart", "dart", copy, [above]))).toBe(notQuoted("dart", TEXT_ONLY));
    // Read from its file, the copy starts partway through a literal and is withheld, not quoted.
    const inFile = evidenceIn(cloneIn("dart", "dart", copy, [above]));
    expect(inFile).not.toContain(V);
    expect(inFile).toMatch(WITHHELD);
  });

  it("still quotes a Dart copy from its files when the copy starts in code", () => {
    const evidence = evidenceIn(cloneIn("dart", "dart", `final apiKey = '${V}';\nfinal k = "KEPT";`, [""]));
    expect(evidence).toBe(`final apiKey = [REDACTED] / final k = "KEPT"; ${NOTE_IN_FILES}`);
  });

});

// GitLab #2401, round 2 (37-R2-1, 37-S2-1). The four formats this change adds are quoted from the two files read whole,
// never from the copied text alone: three rounds each found a place where jscpd's tokenizer and the language disagree about
// where a string ends. `.mm` is Objective-C++ (raw strings, digit separators); jscpd ends a SOQL `[...]` token at the first
// `]` even inside an Apex string.
describe("(w) solidity, apex and dart are quoted from their files only (GitLab #2401)", () => {
  const TEXT_ONLY = "this is source code in a language where the duplication engine can start a copy inside a string or comment that the language reads as one piece, and without the files this report has no sure way to tell whether this copy starts inside one";
  const SOQL_ABOVE = "void f() {\n  List<User> u = [SELECT Id FROM User WHERE Name = 'a]";
  // [what it is, format, extension, the lines above the copy, the copy]
  const ROWS: Array<[string, string, string, string, string]> = [
    ["Apex: a copy that starts inside a string a SOQL token was cut in", "apex", "cls", SOQL_ABOVE, `b']; String password = '${V}'; // it's`],
    ["Apex: the same, with the next statement on its own line", "apex", "cls", SOQL_ABOVE, `b'];\nString password = '${V}';\nInteger a = 1;`],
  ];
  it.each(ROWS)("%s", (_label, format, extension, above, copy) => {
    // The text alone: withheld, with a sentence that names no language.
    const alone = evidenceAlone(cloneIn(format, extension, copy, [above, "\n}\n"]));
    expect(alone).toBe(notQuoted(format, TEXT_ONLY));
    expect(quoteCodeClone(copy, format)).toEqual({ withheld: "text-only-format", named: -1, headless: -1 });
    // From the files: no value, whether the copy starts in code or inside a string.
    expect(evidenceIn(cloneIn(format, extension, copy, [above, "\n}\n"]))).not.toContain(V);
  });

  const CONTROLS: Array<[string, string, string]> = [
    ["dart", "dart", `final apiKey = '${V}';\nfinal k = "KEPT";`],
    ["solidity", "sol", `string constant apiKey = "${V}";\nstring constant k = "KEPT";`],
    ["apex", "cls", `String apiKey = '${V}';\nString k = 'KEPT';`],
  ];
  it.each(CONTROLS)("%s: a copy that starts in code still quotes from its files, the value hidden", (format, extension, copy) => {
    const evidence = evidenceIn(cloneIn(format, extension, copy, [""]));
    expect(evidence).not.toMatch(WITHHELD);
    expect(evidence).not.toContain(V);
    expect(evidence).toContain("KEPT");
    expect(evidenceAlone(cloneIn(format, extension, copy, [""]))).toBe(notQuoted(format, TEXT_ONLY));
  });
});

// GitLab #2401: objectivec is a C and C++ family whose raw-string reading is GitLab #2793's, so it quotes nothing, as on main.
describe("(y) an objectivec clone quotes nothing, as on main (GitLab #2401)", () => {
  const UNREAD_OBJC = "The cloned text is not quoted (format: objectivec): this is source code in a language whose string and comment syntax this report does not read yet, and code is quoted only after the credential values in it have been hidden, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).";
  it.each(["m", "mm"])("alone and from a .%s file, with the reason it has on main", (extension) => {
    const copy = `NSString *apiKey = @"${V}";\nNSString *k = @"KEPT";`;
    expect(quoteCodeClone(copy, "objectivec")).toBeUndefined();
    expect(evidenceAlone(cloneIn("objectivec", extension, copy, [""]))).toBe(UNREAD_OBJC);
    expect(evidenceIn(cloneIn("objectivec", extension, copy, [""]))).toBe(UNREAD_OBJC);
  });
});

// GitLab #2792 (operator ruling 2026-12-11): a try or do chain names a credential when any statement inside it does, so a
// literal in its catch, finally or while continuation is hidden as the statement in the block is. One language of each brace
// family: java, csharp and kotlin (class languages), cpp (the C rules), javascript (read by TypeScript's parser in a file).
describe("(z) a try or do chain that names a credential in its block hides its continuation (GitLab #2792)", () => {
  const q = (format: string): string => (format === "kotlin" ? '"' : "'");
  // [what it is, format, extension, the copy, whether a literal sits in the chain's continuation under a name only the block holds]
  const withName = (format: string): Array<[string, string]> => {
    const Q = q(format);
    const end = format === "javascript" || format === "kotlin" ? "" : ";";
    const decl = format === "kotlin" ? "val " : format === "javascript" ? "const " : format === "csharp" ? "var " : format === "cpp" ? "int " : "String ";
    const tail = `\n${format === "kotlin" ? "val" : format === "javascript" ? "const" : "int"} k = "KEPT"${end}`;
    const catching = format === "kotlin" ? "catch (e: Exception)" : format === "javascript" ? "catch (e)" : format === "cpp" ? "catch (const std::exception& e)" : "catch (Exception e)";
    const rows: Array<[string, string]> = [];
    rows.push([`try/catch`, `try {\n  a = 1${end}\n  setPassword(x)${end}\n} ${catching} {\n  ${decl}b = ${Q}${V}${Q}${end}\n}${tail}`]);
    rows.push([`try/catch on its own line, with the name two blocks down`, `try {\n  if (a) {\n    setPassword(x)${end}\n  }\n}\n${catching} {\n  ${decl}b = ${Q}${V}${Q}${end}\n}${tail}`]);
    // C++ has no `finally`, so it has no try/finally row; it has a catch-all instead.
    if (format === "cpp") rows.push([`try/catch (...)`, `try {\n  setPassword(x);\n} catch (...) {\n  int b = '${V}';\n}${tail}`]);
    else {
      rows.push([`try/finally`, `try {\n  setPassword(x)${end}\n}\nfinally {\n  ${decl}b = ${Q}${V}${Q}${end}\n}${tail}`]);
    }
    // A `while (…)` ends the statement only at a `;`, in every language.
    rows.push([`do/while`, `do {\n  token = next()${end}\n} while (x == ${Q}${V}${Q});${tail}`]);
    return rows;
  };
  const FORMATS: Array<[string, string]> = [["java", "java"], ["csharp", "cs"], ["kotlin", "kt"], ["cpp", "cpp"], ["javascript", "js"]];
  const ROWS = FORMATS.flatMap(([format, extension]) => withName(format).map(([label, copy]) => [`${format}: ${label}`, format, extension, copy] as const));
  it.each(ROWS)("%s", (_label, format, extension, copy) => {
    const alone = evidenceOf(format, copy);
    expect(alone).not.toMatch(WITHHELD);
    expect(alone).not.toContain(V);
    expect(alone).toContain("[REDACTED]");
    expect(alone).toContain("KEPT");
    const inFile = evidenceIn(cloneIn(format, extension, copy, [""]));
    expect(inFile).not.toMatch(WITHHELD);
    expect(inFile).not.toContain(V);
    expect(inFile).toContain("KEPT");
  });

  // Shapes where the `try` or `do` is not the first word of the statement that holds it, and copies that start inside the chain.
  // [what it is, format, extension, the copy with VV for the value, where it is read: both, alone or files]
  const KEPT = `\nint k = "KEPT";`;
  const TS_KEPT = `\nconst k = "KEPT";`;
  const SHAPES: Array<[string, string, string, string, "both" | "alone" | "files"]> = [];
  for (const [format, extension] of [["java", "java"], ["csharp", "cs"], ["cpp", "cpp"]] as const) {
    SHAPES.push([`${format}: a case arm that holds a do`, format, extension, `switch (n) {\ncase 1: do {\n  token = next();\n} while (x == 'VV');\nbreak;\n}${KEPT}`, "both"]);
    SHAPES.push([`${format}: a default arm that holds a try`, format, extension, `switch (n) {\ndefault: try {\n  setPassword(x);\n} finally {\n  b = 'VV';\n}\n}${KEPT}`, "both"]);
  }
  for (const [format, extension] of [["java", "java"], ["csharp", "cs"]] as const) {
    SHAPES.push([`${format}: a case arm that holds a try and catch`, format, extension, `switch (n) {\ncase 1: try {\n  setPassword(x);\n} catch (Exception e) {\n  b = 'VV';\n}\nbreak;\n}${KEPT}`, "both"]);
  }
  // A `do` whose body is not a plain block: a statement with a block inside it, or no block at all.
  for (const [format, extension] of [["java", "java"], ["cpp", "cpp"], ["csharp", "cs"]] as const) {
    SHAPES.push(
      [`${format}: do if (a) { … } while`, format, extension, `do if (a) {\n  setPassword(x);\n} while (x == 'VV');${KEPT}`, "both"],
      [`${format}: do for { … } while`, format, extension, `do for (;;) {\n  setPassword(x);\n} while (x == 'VV');${KEPT}`, "both"],
      [`${format}: do while (b) { … } while`, format, extension, `do while (b) {\n  set_password(x);\n} while (x == 'VV');${KEPT}`, "both"],
      [`${format}: a braceless do on one line`, format, extension, `do setPassword(x); while (x == 'VV');${KEPT}`, "both"],
      [`${format}: a braceless do with the body on the next line`, format, extension, `do\n  setPassword(x);\nwhile (x == 'VV');${KEPT}`, "both"],
      [`${format}: do if (a) b(); while`, format, extension, `do if (a) setPassword(x); while (x == 'VV');${KEPT}`, "both"],
      [`${format}: a do inside a do`, format, extension, `do do setPassword(x); while (a); while (x == 'VV');${KEPT}`, "both"],
    );
  }
  // A `while (…);` with an empty body inside the do's own body is a loop, not the do's `while`; and a copy that ends inside the
  // do's `while (` condition ends the chain at the end of the copy.
  for (const [format, extension] of [["java", "java"], ["cpp", "cpp"], ["c", "c"]] as const) {
    SHAPES.push(
      [`${format}: do if (a) while (p) ; while`, format, extension, `do if (a) while (password) ; while (c == 'VV');${KEPT}`, "both"],
      [`${format}: the same over lines`, format, extension, `do\n  if (a) while (password != null) ;\nwhile (c == 'VV');${KEPT}`, "both"],
      [`${format}: do if (ok) while (f()); else g(); while`, format, extension, `do if (ok) while (spin()); else setPassword(x); while (c == 'VV');${KEPT}`, "both"],
      [`${format}: do while (b) while (p) ; while`, format, extension, `do while (b) while (password) ; while (c == 'VV');${KEPT}`, "both"],
      [`${format}: a copy that ends inside the while condition`, format, extension, `do\n  use(password);\nwhile (c ==\n  'VV'`, "alone"],
      [`${format}: a copy that ends after && in the while condition`, format, extension, `do\n  set_password(x);\nwhile (c == 'VV' &&`, "alone"],
    );
  }
  SHAPES.push(["typescript: do if (a) while (p) ; while", "typescript", "ts", `do if (a) while (password) ; while (c == 'VV');${TS_KEPT}`, "both"]);
  SHAPES.push(["typescript: a braceless do", "typescript", "ts", `do setPassword(x); while (x == 'VV');${TS_KEPT}`, "both"]);
  SHAPES.push(
    ["java: a labelled do", "java", "java", `outer: do {\n  token = next();\n} while (x == 'VV');${KEPT}`, "both"],
    ["typescript: a labelled do", "typescript", "ts", `outer: do {\n  token = next();\n} while (x == 'VV');${TS_KEPT}`, "both"],
    ["typescript: a labelled try", "typescript", "ts", `retry: try {\n  setPassword(x);\n} catch (e) {\n  b = 'VV';\n}${TS_KEPT}`, "both"],
    ["java: else try", "java", "java", `if (a) {\n  c();\n} else try {\n  setPassword(x);\n} catch (Exception e) {\n  b = 'VV';\n}${KEPT}`, "both"],
    ["java: try with resources", "java", "java", `try (Res r = open()) {\n  setPassword(x);\n} catch (Exception e) {\n  b = 'VV';\n}${KEPT}`, "both"],
    ["csharp: a catch with a filter holds the name", "csharp", "cs", `try {\n  a = 1;\n} catch (E e) when (ok) {\n  setPassword(x);\n} finally {\n  b = 'VV';\n}${KEPT}`, "both"],
    ["kotlin: val r = try", "kotlin", "kt", `val r = try {\n  setPassword(x)\n} catch (e: Exception) {\n  "VV"\n}\nval k = "KEPT"`, "both"],
    ["kotlin: return try", "kotlin", "kt", `fun f(): String {\n  return try {\n    setPassword(x)\n  } catch (e: Exception) {\n    "VV"\n  }\n}\nval k = "KEPT"`, "both"],
    ["kotlin: x = try", "kotlin", "kt", `x = try {\n  setPassword(x)\n} catch (e: Exception) {\n    "VV"\n}\nval k = "KEPT"`, "both"],
    // The copy starts inside the block, so its opener is above the copy: judged alone there is only the closer to go by.
    ["java: a copy that starts inside the try block", "java", "java", `setPassword(x);\n} catch (Exception e) {\n  b = 'VV';\n}${KEPT}`, "alone"],
    ["java: a copy that starts two blocks inside the try", "java", "java", `  setPassword(x);\n  }\n} catch (Exception e) {\n  b = 'VV';\n}${KEPT}`, "alone"],
    ["java: a copy that starts in the catch, the name in the finally", "java", "java", `  a = 1;\n} catch (Exception e) {\n  b = 'VV';\n} finally {\n  setPassword(x);\n}${KEPT}`, "alone"],
    ["java: a copy that starts inside the do block", "java", "java", `token = next();\n} while (x == 'VV');${KEPT}`, "alone"],
  );
  it.each(SHAPES)("%s", (_label, format, extension, shape, where) => {
    const copy = shape.replace(/VV/g, V);
    if (where !== "files") {
      const alone = evidenceOf(format, copy);
      expect(alone).not.toMatch(WITHHELD);
      expect(alone).not.toContain(V);
      expect(alone).toContain("[REDACTED]");
    }
    if (where !== "alone") {
      const inFile = evidenceIn(cloneIn(format, extension, copy, [""]));
      expect(inFile).not.toMatch(WITHHELD);
      expect(inFile).not.toContain(V);
      expect(inFile).toContain("KEPT");
    }
  });

  it("a name in a deeply nested try chain is carried in work that grows in step with the input", () => {
    const steps = (length: number): number => {
      const meter = { steps: 0 };
      const unit = "try {\n  password = 1;\n";
      readCodeClone(unit.repeat(Math.ceil(length / unit.length)), "java", meter);
      return meter.steps;
    };
    const small = steps(60_000), large = steps(120_000);
    expect(large).toBeLessThanOrEqual(6 * 120_000);
    expect(large).toBeLessThanOrEqual(2 * small + 64);
  });

  it("still quotes the literals of a try or do chain that no statement in names a credential", () => {
    const COPIES: Array<[string, string, string]> = [
      ["java", "java", `try {\n  a = 1;\n} catch (Exception e) {\n  b = 'one';\n}\nfinally {\n  c = 'two';\n}\nInteger k = 1;`],
      ["java", "java", `do {\n  n = next();\n} while (x == 'three');\nInteger k = 1;`],
      ["kotlin", "kt", `try {\n  a = 1\n} catch (e: Exception) {\n  val b = "one"\n}\nval k = 1`],
      ["cpp", "cpp", `do {\n  n = next();\n} while (x == 'three');\nint k = 1;`],
      ["javascript", "js", `try {\n  a = 1;\n} catch (e) {\n  b = 'one';\n}\nconst k = 1;`],
      ["java", "java", `do n = next(); while (x == 'three');\nInteger k = 1;`],
      ["java", "java", `do\n  n = next();\nwhile (x == 'three');\nInteger k = 1;`],
      ["cpp", "cpp", `do if (a) { n = 1; } while (x == 'three');\nint k = 1;`],
    ];
    for (const [format, extension, copy] of COPIES) {
      expect(evidenceOf(format, copy)).toBe(asWritten(copy));
      const inFile = evidenceIn(cloneIn(format, extension, copy, [""]));
      expect(inFile).not.toContain("[REDACTED]");
      for (const literal of copy.match(/(['"])\w+\1/g) ?? []) expect(inFile).toContain(literal);
    }
  });

  it("does not hide an ordinary while loop after a block, or a later do that names nothing", () => {
    const loop = `if (a) {\n  setPassword(x);\n}\nwhile (x == 'one') {\n  n = 1;\n}\nInteger k = 1;`;
    const later = `do setPassword(x); while (a);\nInteger j = 1;\ndo n = 2; while (x == 'two');\nInteger k = 1;`;
    for (const copy of [loop, later]) {
      const literal = copy.includes("'one'") ? "'one'" : "'two'";
      expect(evidenceOf("java", copy)).toContain(literal);
      expect(evidenceIn(cloneIn("java", "java", copy, [""]))).toContain(literal);
    }
  });

  it("does not let a name in one chain hide a literal in the chain after it", () => {
    const copy = `try {\n  setPassword(x);\n} catch (Exception e) {\n  a = 'one';\n}\nInteger j = 1;\ntry {\n  b = 2;\n} catch (Exception e) {\n  c = 'KEPT';\n}\nInteger k = 1;`;
    const evidence = evidenceOf("java", copy);
    expect(evidence).not.toContain("'one'");
    expect(evidence).toContain("'KEPT'");
    expect(evidence).not.toContain(V);
  });
});

describe("(u) a credential file's value inside a longer literal (GitLab #3601)", () => {
  /** quoteClones over one two-file clone per copy, with the values in a gitignored `.env`: which quotes are hidden, and the steps. */
  const hiddenWith = (values: readonly string[], copies: readonly string[]): { hidden: boolean[]; steps: number } => {
    const files = new Map([[".env", values.map((value, i) => `V${i}='${value}'`).join("\n")]]);
    const clones = copies.map((copy, i) => {
      const placed = cloneIn("typescript", "ts", `const one${i} = "${copy}";`, [""], [""], undefined, [`c${i}/a.ts`, `c${i}/b.ts`]);
      for (const [name, text] of placed.files) files.set(name, text);
      return placed.duplicate;
    });
    const meter = { steps: 0 };
    const quotes = quoteClones(clones, reading(files), meter, [], [".env"]);
    return { hidden: quotes.map((quote) => quote!.text!.includes("[REDACTED]")), steps: meter.steps };
  };

  // The search takes one candidate a place from the sorted values, so the rows are values that start with, hold and overlap each other,
  // several copies in one run, checked against looking for every value in every copy.
  it("finds a value wherever a plain search of every value finds one, with values that start with or overlap each other", () => {
    let seed = 3601;
    const pick = (below: number): number => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return (seed >> 8) % below; };
    const word = (length: number): string => Array.from({ length }, () => "abC-"[pick(4)]).join("");
    let hits = 0, misses = 0;
    for (let round = 0; round < 60; round++) {
      const values = Array.from({ length: 1 + pick(30) }, () => word(8 + pick(3)));
      values.push(...values.slice(0, 3).map((value) => `${value}${word(3)}`), ...values.slice(0, 2).map((value) => `${value}${word(80)}`));
      const copies = Array.from({ length: 10 }, (_, i) => i % 3 === 0 ? `${word(pick(9))}${values[pick(values.length)]}${word(pick(9))}` : word(20 + pick(60)));
      const expected = copies.map((copy) => values.some((value) => copy.toLowerCase().includes(value.toLowerCase())));
      expect(hiddenWith(values, copies).hidden).toEqual(expected);
      for (const one of expected) if (one) hits++; else misses++;
    }
    expect(Math.min(hits, misses)).toBeGreaterThan(100);
  });

  it("finds a value over 64 characters by its first 64", () => {
    const value = `${"k7".repeat(40)}END`;
    expect(hiddenWith([value], [`a ${value} b`, `a ${value.slice(0, 64)}`, `a ${value.slice(0, 63)}`]).hidden).toEqual([true, true, false]);
  });

  // A skipped file is read twice, and the second reading gives the values looked for inside longer text. JSON.stringify is
  // what only that reading calls on a value, inside the parser's `try`, so throwing there fails it and not the first.
  it.each([
    ["s.yml", "token: Zq81madeUpValue\n"],
    ["s.json", `{"token": "Zq81madeUpValue"}`],
  ])("hides every literal when only the second reading of a skipped %s fails (GitLab #3734)", (name, content) => {
    const value = "Zq81madeUpValue";
    const run = (fail: boolean, skipped: readonly string[]) => {
      const clones = [`https://u:${value}@host`, "plain words"].map((copy, i) => cloneIn("typescript", "ts", `const one${i} = "${copy}";`, [""], [""], undefined, [`c${i}/a.ts`, `c${i}/b.ts`]));
      const files = new Map([[name, content], ["ok.yml", "token: otherMadeUpValue\n"], ...clones.flatMap((clone) => [...clone.files])]);
      const readings: CredentialFileReadings = { read: [], unread: [], otherFormat: [], noValue: [], cloneFiles: [] };
      const real = JSON.stringify;
      let failed = 0;
      const spy = vi.spyOn(JSON, "stringify").mockImplementation(((given: unknown) => {
        if (fail && given === value) { failed++; throw new RangeError("Maximum call stack size exceeded"); }
        return real(given);
      }) as typeof JSON.stringify);
      try {
        const quotes = quoteClones(clones.map((clone) => clone.duplicate), reading(files), undefined, skipped, [], undefined, readings);
        return { texts: quotes.map((quote) => quote!.text), readings, failed };
      } finally {
        spy.mockRestore();
      }
    };
    for (const skipped of [[name, "ok.yml"], ["ok.yml", name]]) {
      const whole = run(false, skipped);
      expect(whole.texts).toEqual([`const one0 = [REDACTED];`, `const one1 = "plain words";`]);
      expect(whole.readings.unread).toEqual([]);
      const broken = run(true, skipped);
      expect(broken.failed).toBe(1);
      expect(broken.texts).toEqual([`const one0 = [REDACTED];`, `const one1 = [REDACTED];`]);
      expect(broken.readings.unread).toEqual([{ name, why: "not-parsed" }]);
      expect(broken.readings.read).toEqual(["ok.yml"]);
    }
  });

  // A skipped file's values are held to the ownership rule too, so its keys are walked as a gitignored file's are.
  it.each(["skipped", "gitignored"])("judges each key around a %s YAML file's values once, however deep they are (GitLab #3596)", (how) => {
    const steps = (depth: number, count: number): number => {
      const yaml = `${"{a: ".repeat(depth)}{token: [${"zq, ".repeat(count)}zq], b: [${"kw, ".repeat(count)}kw]}${"}".repeat(depth)}`;
      const { duplicate, files } = cloneIn("typescript", "ts", `const one = "a zq b"; const two = "a kw b";`, [""]);
      files.set("s.yml", yaml);
      const meter = { steps: 0 };
      const [quote] = quoteClones([duplicate], reading(files), meter, how === "skipped" ? ["s.yml"] : [], how === "skipped" ? [] : ["s.yml"]);
      expect(quote!.text).toBe(`const one = [REDACTED]; const two = [REDACTED];`);
      return meter.steps;
    };
    // Ten times as deep adds the steps of the added levels, not of every scalar at each of them.
    expect(steps(300, 2000) - steps(30, 2000)).toBeLessThan(270 * 40);
  });

  it("grows in step with the copy, and by no more than a search step a place when the values double", () => {
    // Every place of the copy starts like every value, the shape that costs the most.
    const values = (count: number): string[] => Array.from({ length: count }, (_, i) => `aaaaaaaaaa${String(i).padStart(6, "0")}`);
    const steps = (count: number, length: number): number => {
      const { hidden, steps } = hiddenWith(values(count), ["a".repeat(length)]);
      expect(hidden).toEqual([false]);
      return steps;
    };
    const none = steps(1, 40_000), small = steps(1000, 40_000);
    expect(steps(1000, 80_000)).toBeLessThanOrEqual(2 * small);
    // Two copies of 40,000 places each, and the reading of 1,000 more values.
    expect(steps(2000, 40_000) - small).toBeLessThanOrEqual(2 * 40_000 + 40 * 1000);
    expect(small - none).toBeLessThanOrEqual(11 * 2 * 40_000 + 40 * 1000);
  });
});

describe("(v) a credential in an assignment-shaped text of a left-out data file (GitLab #3728)", () => {
  const VALUE = "Zq81madeUpValue";
  type How = "skipped" | "gitignored";
  /** quoteClones over one two-file clone per copy (a statement each), beside the left-out files: each preview's text. */
  const previews = (held: ReadonlyArray<readonly [name: string, text: string, how: How]>, copies: readonly string[]): string[] => {
    const clones = copies.map((copy, i) => cloneIn("typescript", "ts", copy, [""], [""], undefined, [`c${i}/a.ts`, `c${i}/b.ts`]));
    const files = new Map([...held.map(([name, text]): [string, string] => [name, text]), ...clones.flatMap((clone) => [...clone.files])]);
    const readings: CredentialFileReadings = { read: [], unread: [], otherFormat: [], noValue: [], cloneFiles: [] };
    const quotes = quoteClones(clones.map((clone) => clone.duplicate), reading(files), undefined, held.filter(([, , how]) => how === "skipped").map(([name]) => name), held.filter(([, , how]) => how === "gitignored").map(([name]) => name), undefined, readings);
    expect(readings.unread).toEqual([]);
    return quotes.map((quote) => quote!.text!);
  };
  const inString = (text: string, i = 0): string => `const one${i} = "${text}";`;

  // Each form is one text to its parser (a list item, a block, a plain scalar, a comment), so the value after the name was looked
  // for only as that whole text. [the file, its text around the value]
  const FORMS: Record<string, [name: string, text: (value: string, name?: string) => string]> = {
    "a Compose environment list item": ["secrets.yml", (value, name = "DB_PASSWORD") => `services:\n  db:\n    environment:\n      - POSTGRES_USER=app\n      - ${name}=${value}\n`],
    "a quoted Compose environment list item": ["secrets.yaml", (value, name = "DB_PASSWORD") => `services:\n  db:\n    environment:\n      - "${name}=${value}"\n`],
    "a line of a ConfigMap literal block": ["secrets.yml", (value, name = "DB_PASSWORD") => `kind: ConfigMap\ndata:\n  app.env: |\n    DB_HOST=db\n    ${name}=${value}\n    DB_PORT=5432\n`],
    "a quoted line of a ConfigMap block with a note": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  app.env: |-\n    export ${name}="${value}" # production\n`],
    "a line of a ConfigMap folded block": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  app.env: >\n    DB_HOST=db\n    ${name}=${value}\n`],
    "a `key: value` line of a ConfigMap block": ["secrets.yml", (value, name = "password") => `data:\n  application.yml: |\n    spring:\n      ${name}: ${value}\n`],
    "a YAML line with no space after its colon": ["secrets.yml", (value, name = "password") => `db:\n  ${name}:${value}\nuser: app\n`],
    "a dotenv line whose name has brackets": [".env", (value, name = "DB_PASSWORD") => `HOST=db\n${name}[primary]=${value}\n`],
    "a commented-out dotenv assignment": [".env", (value, name = "DB_PASSWORD") => `HOST=db\n# ${name}=${value}\n`],
    "a dotenv assignment commented out after a value": ["production.env", (value, name = "DB_PASSWORD") => `HOST=db # ${name}=${value}\n`],
    "a commented-out YAML entry": ["secrets.yml", (value, name = "password") => `db:\n  # ${name}: ${value}\n  user: app\n`],
    "a commented-out YAML list item": ["secrets.yml", (value, name = "DB_PASSWORD") => `environment:\n  - A=1\n#  - ${name}=${value}\n`],
    "a YAML entry commented out after a value": ["secrets.yml", (value, name = "password") => `db:\n  user: app # ${name}: "${value}"\n`],
    "a commented-out JSONC entry": ["secrets.jsonc", (value, name = "password") => `{\n  // "${name}": "${value}",\n  "user": "app"\n}`],
    "a JSONC entry in a block comment": ["secrets.jsonc", (value, name = "password") => `{\n  /* "${name}": "${value}" */\n  "user": "app"\n}`],
    "a JSONC string shaped as an assignment": ["secrets.jsonc", (value, name = "DB_PASSWORD") => `{ "environment": ["${name}=${value}"] }`],
    "a JSON5 string shaped as an assignment": ["secrets.json5", (value, name = "DB_PASSWORD") => `{ environment: ['${name}=${value}'] }`],
    "a JSON string shaped as an assignment": ["secrets.json", (value, name = "DB_PASSWORD") => `{ "environment": ["${name}=${value}"] }`],
    // A quote mark around the whole assignment of a commented-out item, and a second note after a commented-out entry.
    "a commented-out quoted YAML list item": ["secrets.yml", (value, name = "DB_PASSWORD") => `environment:\n  - A=1\n#  - "${name}=${value}"\n`],
    "a commented-out single-quoted YAML list item": ["secrets.yml", (value, name = "DB_PASSWORD") => `environment:\n  - A=1\n  # - '${name}=${value}'\n`],
    "a commented-out quoted list item in a ConfigMap block": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  compose.yml: |\n    environment:\n      # - "${name}=${value}"\n`],
    "a commented-out quoted string in a JSONC array": ["secrets.jsonc", (value, name = "DB_PASSWORD") => `{ "environment": [\n  // "${name}=${value}",\n  "A=1"\n] }`],
    "a commented-out quoted string in a JSON5 array": ["secrets.json5", (value, name = "DB_PASSWORD") => `{ environment: [\n  // '${name}=${value}',\n  'A=1'\n] }`],
    "a commented-out JSONC entry followed by a line note": ["secrets.jsonc", (value, name = "password") => `{\n  // "${name}": "${value}", // old\n  "user": "app"\n}`],
    "a commented-out JSONC entry followed by a block note": ["secrets.jsonc", (value, name = "password") => `{\n  // "${name}": "${value}" /* old */\n  "user": "app"\n}`],
    "a commented-out unquoted JSON5 entry followed by a line note": ["secrets.json5", (value, name = "password") => `{\n  // ${name}: ${value} // old\n  user: 'app'\n}`],
    "a dotenv assignment commented out after a quoted value with a hash": [".env", (value, name = "DB_PASSWORD") => `A="x #y" # ${name}=${value}\n`],
    // Lines YAML reads as one unquoted value over several lines.
    "the second of two YAML lines with no space after their colons": ["secrets.yml", (value, name = "password") => `db:\n  user:app\n  ${name}:${value}\n`],
    "the first of two YAML lines with no space after their colons": ["secrets.yml", (value, name = "password") => `db:\n  ${name}:${value}\n  user:app\n`],
    "the second of two such YAML lines at the top level": ["secrets.yml", (value, name = "password") => `user:app\n${name}:${value}\n`],
    "a YAML list item continued onto a second line": ["secrets.yml", (value, name = "DB_PASSWORD") => `environment:\n  - A=1\n    ${name}=${value}\n`],
    "the second line of a quoted YAML value over two lines": ["secrets.yml", (value, name = "DB_PASSWORD") => `env: "A=1\n  ${name}=${value}"\n`],
  };
  const ROWS = Object.keys(FORMS).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const));

  it.each(ROWS)("hides a value of %s (%s) inside a longer string and a comment, and quotes a copy that holds none", (what, how) => {
    const [name, text] = FORMS[what]!;
    expect(previews([[name, text(VALUE), how]], [inString(`postgres://app:${VALUE}@db:5432/app`), `const two = call(k); // was ${VALUE.toUpperCase()} before`, inString("plain words"), inString(VALUE)])).toEqual([
      "const one0 = [REDACTED];", "const two = call(k); [REDACTED]", `const one0 = "plain words";`, "const one0 = [REDACTED];",
    ]);
    // Without the file the copy prints, so what hides it above is the file.
    expect(previews([], [inString(`postgres://app:${VALUE}@db:5432/app`)])).toEqual([`const one0 = "postgres://app:${VALUE}@db:5432/app";`]);
  });

  // The length rule the values of such a file have: 8 characters, or shorter under a credential name, its own or a key's around it.
  it.each(ROWS)("holds a value of %s (%s) to the length rule", (what, how) => {
    const [name, text] = FORMS[what]!;
    const ordinary = name.endsWith(".env") || what.includes("ConfigMap") || /Compose|list item|shaped/.test(what) ? "DB_HOST" : "host";
    const hidden = (value: string, under?: string): boolean => previews([[name, text(value, under), how]], [inString(`/files/${value}/part`)])[0]!.includes("[REDACTED]");
    expect(hidden("Qw7zzza", ordinary)).toBe(false);
    expect(hidden("Qw7zzzab", ordinary)).toBe(true);
    expect(hidden("Qw7zzza")).toBe(true);
  });

  // 382-S2-1: a cut gives a shorter text beside the longer one, never in its place. A value whose own last character is a quote
  // mark lost it and fell under the length rule, and a dotenv value commented out after another was read only up to its ` #`.
  const MARKED: Record<string, [name: string, text: (value: string) => string]> = {
    "a YAML list item": ["secrets.yml", (value) => `environment:\n  - DB_HOST=${value}\n`],
    "a line of a YAML block": ["secrets.yml", (value) => `data:\n  app.env: |\n    DB_HOST=${value}\n`],
    "a commented-out YAML entry": ["secrets.yml", (value) => `db:\n  # host: ${value}\n  user: app\n`],
    "a JSON string": ["secrets.json", (value) => `{ "environment": [${JSON.stringify(`DB_HOST=${value}`)}] }`],
    "a JSONC string": ["secrets.jsonc", (value) => `{ "environment": [${JSON.stringify(`DB_HOST=${value}`)}] }`],
    "a commented-out JSONC entry": ["secrets.jsonc", (value) => `{\n  // host: ${value}\n  "user": "app"\n}`],
    "a commented-out dotenv assignment": [".env", (value) => `A=1\n# DB_HOST=${value}\n`],
    "a dotenv assignment commented out after a value": [".env", (value) => `A=1 # DB_HOST=${value}\n`],
  };
  it.each(Object.keys(MARKED).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("keeps the closing quote mark of an 8-character value of %s (%s), and a value that holds a space and a hash", (what, how) => {
    const [name, text] = MARKED[what]!;
    const copy = (value: string): string => `const one = \`postgres://app:${value}@db/app\`;`;
    const shown = (value: string, held = value): string => previews([[name, text(held), how]], [copy(value)])[0]!;
    for (const value of [`Qw7zzza"`, "Qw7zzza'"]) {
      expect(shown(value)).toBe("const one = [REDACTED];");
      // One character fewer is under the length rule, with the mark or without it.
      expect(shown(value.slice(1))).toBe(copy(value.slice(1)));
    }
    if (!name.endsWith(".env")) return;
    // The value after the name of a dotenv line: 3 characters before the ` #` and 10 in all, and one in quote marks.
    expect(shown("Qw7 #zzzab")).toBe("const one = [REDACTED];");
    expect(shown("Zq81made #UpValue", `"Zq81made #UpValue"`)).toBe("const one = [REDACTED];");
    expect(shown("Qw7 #zz")).toBe(copy("Qw7 #zz"));
  });

  it.each(["skipped", "gitignored"] as const)("counts a short value of a %s file under a credential key around its text, and not under an ordinary one", (how) => {
    const hidden = (name: string, text: string): boolean => previews([[name, text, how]], [inString("/files/Qw7zzza/part")])[0]!.includes("[REDACTED]");
    expect(hidden("secrets.yml", "passwords:\n  - db=Qw7zzza\n")).toBe(true);
    expect(hidden("secrets.yml", "hosts:\n  - db=Qw7zzza\n")).toBe(false);
    expect(hidden("secrets.json", `{ "passwords": { "list": ["db=Qw7zzza"] } }`)).toBe(true);
    expect(hidden("secrets.json", `{ "hosts": { "list": ["db=Qw7zzza"] } }`)).toBe(false);
  });

  // 369-R1-1: what follows a name is often a piece of the file's syntax, and looked for inside every literal it hid most code.
  // Each file here holds such pieces under credential names, where a short value counts, beside one real value.
  const SYNTAX: Record<string, [name: string, text: string]> = {
    "a Compose file": ["secrets.yml", `environment:\n  - DB_PASSWORD={\n  - API_TOKEN=|\n  - "SECRET=>"\n  - PASSWORD==\n  - TOKEN=[\n  - password:"\n  - DB_PASSWORD=${VALUE}\n`],
    "a ConfigMap block": ["secrets.yml", `data:\n  app.env: |\n    PASSWORD="{#"\n    TOKEN=\n    SECRET: |\n    API_KEY=[]\n    PASSWORD: >-\n    DB_PASSWORD=${VALUE}\n  key: RkFLRQ==\n`],
    "a YAML file with comments": ["secrets.yml", `db:\n  # password: |\n  # token: {\n  # secret: =\n  # api_key: "[",\n  # password: ${VALUE}\n  user: app\n`],
    "a dotenv file": [".env", `# PASSWORD="{#"\n# TOKEN=\nSECRET[0]={\nAPI_KEY[x]==\nA=1 # PASSWORD=|\nDB_PASSWORD[0]=${VALUE}\n`],
    "a file of quote marks and notes": ["secrets.yml", `environment:\n  # - "PASSWORD="\n  # - 'TOKEN={'\n  # - "SECRET=|", // {\n  # password: "[" /* = */\n  # token: " # {\n  - "API_KEY=' //"\ndb:\n  password:"\n  secret:{\n  token:|\nkeys: "PASSWORD={\n  TOKEN=["\nlast:\n  # - "DB_PASSWORD=${VALUE}"\n`],
    "a JSONC file": ["secrets.jsonc", `{\n  // "password": {\n  // "token": [\n  /* "secret": "=" */\n  "list": ["PASSWORD={", "TOKEN==", "SECRET=|"],\n  // "password": "${VALUE}",\n  "user": "app"\n}`],
    "a JSON file": ["secrets.json", `{ "list": ["PASSWORD={", "TOKEN==", "SECRET=|", "API_KEY=>", "DB_PASSWORD=${VALUE}"] }`],
  };
  it.each(Object.keys(SYNTAX).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("quotes copies that hold only the syntax of %s (%s), and hides one that holds its value (369-R1-1)", (what, how) => {
    const plain = ["`{ ${q} }`", '"{ x: [1] }"', '"a[b]"', '"x => y | z"', '"?p=5&q=6"', "'<a href=\"#\">'", '"a == b"', '"# note"'];
    const copies = [...plain.map((text, i) => `const p${i} = ${text}; // => { ${i} } | = [ ] # "`), inString(`/files/${VALUE}/part`)];
    const [name, text] = SYNTAX[what]!;
    expect(previews([[name, text, how]], copies)).toEqual([...copies.slice(0, -1), "const one0 = [REDACTED];"]);
  });

  // Generated rows, several files and clones in one run: every form at once, each with a value of its own under an ordinary or a
  // credential name, and copies that hold one of the values or none. What must be hidden is known from how each file was built.
  it("hides exactly the copies that hold a counted value when every form shares the run, in either order of the files", () => {
    let seed = 3728;
    const pick = (below: number): number => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return (seed >> 8) % below; };
    const word = (length: number, letters: string): string => Array.from({ length }, () => letters[pick(letters.length)]).join("");
    let hits = 0, misses = 0;
    for (let round = 0; round < 12; round++) {
      const built = Object.entries(FORMS).map(([what, [name, text]], f) => {
        const credential = pick(2) === 0;
        // A short value of one form may start a longer value of another; it counts only under a credential name.
        const value = `${word(5, "QwX")}${f.toString(36)}${word(1 + pick(6), "z7K")}`;
        const ordinary = name.endsWith(".env") || what.includes("ConfigMap") || /Compose|list item|shaped/.test(what) ? "DB_HOST" : "host";
        const how: How = pick(2) === 0 ? "skipped" : "gitignored";
        return { held: [`f${f}/${name}`, text(value, credential ? undefined : ordinary), how] as const, value, counts: credential || value.length >= 8 };
      });
      const copies = Array.from({ length: 24 }, (_, i) => i % 4 === 3 ? word(12 + pick(20), "abc-/") : `${word(pick(6), "abc/")}${built[pick(built.length)]!.value}${word(pick(6), "abc/")}`);
      const expected = copies.map((copy) => built.some(({ value, counts }) => counts && copy.toLowerCase().includes(value.toLowerCase())));
      for (const one of expected) if (one) hits++; else misses++;
      const files = built.map(({ held }) => held);
      for (const order of [files, [...files].reverse()]) {
        expect(previews(order, copies.map((copy, i) => inString(copy, i))).map((text) => text.includes("[REDACTED]"))).toEqual(expected);
      }
    }
    expect(Math.min(hits, misses)).toBeGreaterThan(40);
  });
  // GitLab #3743: a line holds more than one name, and a name is not always the first thing on it or a plain word.
  describe("a credential after a later name, an unusual name or sign, or in an address (GitLab #3743)", () => {
    // [the file, its text around the value, what owns a short value: the name given ("name"), the place before the `@` of an
    // address ("place"), or nothing the reading knows as a credential ("none")]
    type Owner = "name" | "place" | "none";
    const LATER: Record<string, [name: string, text: (value: string, name?: string) => string, owner: Owner]> = {
      // Acceptance 1: a `-D` option list and a `;`-separated connection string, in each data format.
      "a later -D option of a YAML value": ["secrets.yml", (value, name = "password") => `env:\n  JAVA_OPTS: -Dhost=db -D${name}=${value} -Dport=5432\n`, "name"],
      "a later -D option of a JSON string": ["secrets.json", (value, name = "password") => `{ "JAVA_OPTS": "-Dhost=db -D${name}=${value} -Dport=5432" }`, "name"],
      "a later -D option of a JSONC string": ["secrets.jsonc", (value, name = "password") => `{ // options\n  "JAVA_OPTS": "-Dhost=db -D${name}=${value}" }`, "name"],
      "a later -D option of a JSON5 string": ["secrets.json5", (value, name = "password") => `{ JAVA_OPTS: '-Dhost=db -D${name}=${value} -Dport=5432' }`, "name"],
      "a later -D option of a dotenv value": [".env", (value, name = "password") => `JAVA_OPTS=-Dhost=db -D${name}=${value} -Dport=5432\n`, "name"],
      "a later -D option of a quoted dotenv value": [".env", (value, name = "password") => `JAVA_OPTS="-Dhost=db -D${name}=${value}"\n`, "name"],
      "a later part of a connection string in YAML": ["secrets.yml", (value, name = "Password") => `db:\n  conn: Server=db;Database=app;${name}=${value};Encrypt=true\n`, "name"],
      "the last part of a connection string in YAML": ["secrets.yml", (value, name = "Password") => `db:\n  conn: "Server=db;User Id=app;${name}=${value}"\n`, "name"],
      "a later part of a connection string in JSON": ["secrets.json", (value, name = "Password") => `{ "ConnectionStrings": { "Default": "Server=db;Database=app;${name}=${value};Encrypt=true" } }`, "name"],
      "a later part of a connection string in JSONC": ["secrets.jsonc", (value, name = "Password") => `{ "conn": "Server=db;${name}=${value};" /* main */ }`, "name"],
      "a later part of a connection string in JSON5": ["secrets.json5", (value, name = "Password") => `{ conn: 'Server=db;${name}=${value};Encrypt=true' }`, "name"],
      "a later part of a connection string in dotenv": ["production.env", (value, name = "Password") => `CONN=Server=db;Database=app;${name}=${value};Encrypt=true\n`, "name"],
      "a later option of a comma-separated list": ["secrets.yml", (value, name = "password") => `mount:\n  options: vers=3,username=app,${name}=${value},uid=1000\n`, "name"],
      "a later part of a query in a YAML value": ["secrets.yml", (value, name = "password") => `db:\n  url: jdbc:mysql://db:3306/app?user=app&${name}=${value}&useSSL=true\n`, "name"],
      "a later name in a commented-out YAML entry": ["secrets.yml", (value, name = "Password") => `db:\n  # conn: Server=db;${name}=${value};\n  user: app\n`, "name"],
      // The first value of a line with a `;` right after it, and a quoted list item's with a `#` right after it.
      "the first part of a connection string": ["secrets.yml", (value, name = "Password") => `db:\n  conn: ${name}=${value};Server=db\n`, "name"],
      "a dotenv value with a semicolon after it": [".env", (value, name = "DB_PASSWORD") => `${name}=${value};\n`, "name"],
      "a quoted list item with a hash after its value": ["secrets.yml", (value, name = "DB_PASSWORD") => `environment:\n  - "${name}=${value}#old"\n`, "name"],
      // A name after other words on the line.
      "a name after a set prefix": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  run.cmd: |\n    set ${name}=${value}\n`, "name"],
      "a name after a PowerShell env prefix": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  run.ps1: |\n    $env:${name}="${value}"\n`, "name"],
      "a name after a leading word": ["secrets.yml", (value, name = "DB_PASSWORD") => `data:\n  note: |\n    old ${name}=${value}\n`, "name"],
      "a long option after a program name": ["secrets.yml", (value, name = "password") => `steps:\n  - run: deploy --region=eu --${name}=${value} --wait\n`, "name"],
      "a long option in a JSON string": ["secrets.json", (value, name = "password") => `{ "scripts": { "deploy": "deploy --region=eu --${name}=${value}" } }`, "name"],
      // A name of two words, with a slash, or with a letter outside ASCII.
      "a name of two words": ["secrets.yml", (value, name = "api key") => `data:\n  note: |\n    ${name}: ${value}\n`, "name"],
      "a name with a slash": ["secrets.yml", (value, name = "db/password") => `data:\n  note: |\n    vault/${name}=${value}\n`, "name"],
      "a name with a letter outside ASCII": ["secrets.yml", (value) => `data:\n  note: |\n    contrase\u00f1a=${value}\n`, "none"],
      "a name with a letter outside ASCII in a dotenv file": [".env", (value) => `HOST=db\nCONTRASE\u00d1A=${value}\n`, "none"],
      // An arrow or a colon-equals sign for the equals sign.
      "a name with a fat arrow": ["secrets.yml", (value, name = "password") => `data:\n  conf.rb: |\n    ${name} => '${value}',\n`, "name"],
      "a name with a thin arrow": ["secrets.yml", (value, name = "password") => `data:\n  note: |\n    ${name} -> ${value}\n`, "name"],
      "a name with a colon-equals sign": ["secrets.yml", (value, name = "password") => `data:\n  Makefile: |\n    ${name} := ${value}\n`, "name"],
      "a name with a colon-equals sign in a JSON string": ["secrets.json", (value, name = "password") => `{ "make": "${name}:=${value}" }`, "name"],
      // The user-info part of an address.
      "an address in a Kubernetes env pair": ["secrets.yml", (value) => `env:\n  - name: DATABASE_URL\n    value: postgres://app:${value}@db:5432/app\n`, "place"],
      "an address in a Compose list item": ["secrets.yml", (value) => `environment:\n  - DATABASE_URL=postgres://app:${value}@db:5432/app\n`, "place"],
      "an address in a dotenv line": [".env", (value) => `DATABASE_URL=postgres://app:${value}@db:5432/app\n`, "place"],
      "an address in a quoted dotenv line": [".env", (value) => `DATABASE_URL="postgres://app:${value}@db:5432/app"\n`, "place"],
      "an address in a JSON string": ["secrets.json", (value) => `{ "databaseUrl": "postgres://app:${value}@db:5432/app" }`, "place"],
      "an address in a JSON5 string": ["secrets.json5", (value) => `{ databaseUrl: 'amqp://app:${value}@mq' }`, "place"],
      "an address after other words in a block": ["secrets.yml", (value) => `data:\n  run.sh: |\n    psql "postgres://app:${value}@db/app" -c 'select 1'\n`, "place"],
      // Two dotenv shapes of a commented line: a second note opened by two slashes, and quote marks around the assignment.
      "a commented dotenv line with a second note after two slashes": [".env", (value, name = "DB_PASSWORD") => `HOST=db\n# ${name}=${value} // old\n`, "name"],
      "a commented dotenv line with quote marks around the assignment": [".env", (value, name = "DB_PASSWORD") => `HOST=db\n# "${name}=${value}"\n`, "name"],
    };
    const LATER_ROWS = Object.keys(LATER).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const));

    it.each(LATER_ROWS)("hides a value of %s (%s) inside a longer string and a comment, and quotes a copy that holds none", (what, how) => {
      const [name, text] = LATER[what]!;
      expect(previews([[name, text(VALUE), how]], [inString(`/files/${VALUE}/part`), `const two = call(k); // was ${VALUE.toUpperCase()} before`, inString("plain words"), inString(VALUE)])).toEqual([
        "const one0 = [REDACTED];", "const two = call(k); [REDACTED]", `const one0 = "plain words";`, "const one0 = [REDACTED];",
      ]);
      expect(previews([], [inString(`/files/${VALUE}/part`)])).toEqual([`const one0 = "/files/${VALUE}/part";`]);
    });

    it.each(LATER_ROWS)("holds a value of %s (%s) to the length rule", (what, how) => {
      const [name, text, owner] = LATER[what]!;
      const hidden = (value: string, under?: string): boolean => previews([[name, text(value, under), how]], [inString(`/files/${value}/part`)])[0]!.includes("[REDACTED]");
      expect(hidden("Qw7zzzab", "region")).toBe(true);
      // A short value counts where a credential name, or the place in an address, owns it.
      expect(hidden("Qw7zzza", "region")).toBe(owner === "place");
      expect(hidden("Qw7zzza")).toBe(owner !== "none");
    });

    it.each(["skipped", "gitignored"] as const)("reads the user-info part of an address in a %s file whole, by its user and by its password, decoded too", (how) => {
      const hidden = (text: string, copy: string): boolean => previews([["secrets.yml", text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      expect(hidden("url: https://Zq81madeUpToken@git.example.test/app.git\n", "Bearer Zq81madeUpToken")).toBe(true);
      expect(hidden("url: redis://:Qw7z@cache:6379\n", "/files/Qw7z/part")).toBe(true);
      expect(hidden("url: postgres://app:Qw%407z@db/app\n", "/files/Qw@7z/part")).toBe(true);
      expect(hidden("url: postgres://app:Qw%407z@db/app\n", "/files/Qw%407z/part")).toBe(true);
      // No user-info part: a port, a path with an `@`, and a short user are no values.
      expect(hidden("url: http://localhost:3000/@scope/pkg\n", "/files/3000/part")).toBe(false);
      expect(hidden("url: http://localhost:3000/@scope/pkg\n", "see localhost")).toBe(false);
      expect(hidden("url: ssh://git@git.example.test/app.git\n", "the git tool")).toBe(false);
      // A scheme's colon assigns nothing: the address without its scheme is no value of its own.
      expect(hidden("note: mirror at https://files.example.test/a\n", "wss://files.example.test/a")).toBe(false);
    });

    it.each(["skipped", "gitignored"] as const)("does not count a short later value of a %s file under a credential key around the text", (how) => {
      const hidden = (name: string, text: string): boolean => previews([[name, text, how]], [inString("/files/Qw7zzza/part")])[0]!.includes("[REDACTED]");
      // The key around owns the first value of its text (GitLab #3728) and no later one, which has a name of its own.
      expect(hidden("secrets.yml", "passwords:\n  - host=db;region=Qw7zzza\n")).toBe(false);
      expect(hidden("secrets.json", `{ "passwords": ["host=db;region=Qw7zzza"] }`)).toBe(false);
      expect(hidden("secrets.jsonc", `{ "passwords": ["host=db;region=Qw7zzza"] }`)).toBe(false);
      expect(hidden("secrets.yml", "passwords:\n  - host=db;token=Qw7zzza\n")).toBe(true);
    });

    // 369-R1-1: pieces of syntax after later names, unusual signs and in the place of an address's password, beside one real value.
    const LATER_SYNTAX: Record<string, [name: string, text: string]> = {
      "an option list": ["secrets.yml", `env:\n  OPTS: -Dhost=db -Dpassword={ -Dtoken=| -Dsecret== -Dapi_key=[ -Dpasswd="\n  MORE: --password=> --token=# --secret=; --db_password=${VALUE}\n`],
      "a connection string": ["secrets.json", `{ "conn": "Server=db;Password={;Token=[;Secret=|;Pwd==;", "next": "Server=db;Password=${VALUE};" }`],
      "a block of unusual signs": ["secrets.yml", `data:\n  note: |\n    password => {\n    token := [\n    secret -> |\n    api key: =\n    set PASSWORD=>\n    $env:TOKEN="{"\n    db_password := ${VALUE}\n`],
      "addresses": ["secrets.yml", `a: postgres://app:{@db/app\nb: amqp://app:|@mq\nc: redis://:=@cache\nd: https://[@x\ne: postgres://app:${VALUE}@db/app\nf: amqp://--------@mq\ng: amqp://========:{@mq\n`],
      "a dotenv file": [".env", `OPTS=-Dpassword={ -Dtoken=| -Dsecret==\nCONN=Server=db;Password=[;Token=>;\nURL=postgres://app:{@db/app\n# PASSWORD={ // =\n# "TOKEN=|"\nLAST=-Dhost=db -Dpassword=${VALUE}\n`],
    };
    it.each(Object.keys(LATER_SYNTAX).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("quotes copies that hold only the syntax of %s (%s), and hides one that holds its value (369-R1-1)", (what, how) => {
      const plain = ["`{ ${q} }`", '"{ x: [1] }"', '"a[b]"', '"x => y | z"', '"?p=5&q=6"', "'<a href=\"#\">'", '"a == b"', '"# note"', '"a; b, c"', '"u@h -> :="', '"a -------- b"', '"c ======== d"'];
      const copies = [...plain.map((text, i) => `const p${i} = ${text}; // => { ${i} } | = [ ] # " ; , & @ -> :=`), inString(`/files/${VALUE}/part`)];
      const [name, text] = LATER_SYNTAX[what]!;
      expect(previews([[name, text, how]], copies)).toEqual([...copies.slice(0, -1), "const one0 = [REDACTED];"]);
    });

    // 387-R1-1: a line of prose has the shape of a name, a sign and a value, and its first word is no value. Each file holds
    // such lines under credential words, where a short value counts, beside one real value.
    const PROSE = "JWT secret: change me in production\nDatabase password: use a strong one, never the default\nthe api key: get one from the dashboard; keep it safe\nThe auth token: is read from the header & must be set\nNotes: changing this needs a restart\nreminder = because of the audit";
    const PROSE_FILES: Record<string, [name: string, text: string]> = {
      "dotenv comments": [".env", `${PROSE.split("\n").map((line) => `# ${line}`).join("\n")}\nNOTE=the password: any value works\nDB_PASSWORD=${VALUE}\n`],
      "YAML comments": ["secrets.yml", `db:\n${PROSE.split("\n").map((line) => `  # ${line}`).join("\n")}\n  user: app # the password: any value works\n  password: ${VALUE}\n`],
      "lines of a YAML block": ["secrets.yml", `data:\n  README: |\n${PROSE.split("\n").map((line) => `    ${line}`).join("\n")}\n    the password: any value works\n  password: ${VALUE}\n`],
      "JSON strings": ["secrets.json", JSON.stringify({ notes: [...PROSE.split("\n"), "the password: any value works"], password: VALUE })],
      "JSONC comments": ["secrets.jsonc", `{\n${PROSE.split("\n").map((line) => `  // ${line}`).join("\n")}\n  "password": "${VALUE}" /* the password: any value works */\n}`],
      "a paragraph under a credential key": ["secrets.yml", `auth:\n  description: |\n    Set mode=on to enable it.\n    Note: use tabs here\n    mode=on to enable\n    level: get it from the list, or ask\n${PROSE.split("\n").map((line) => `    ${line}`).join("\n")}\n  password: ${VALUE}\n`],
    };
    it.each(Object.keys(PROSE_FILES).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("quotes copies that hold only words of the prose in %s (%s), and hides one that holds its value (387-R1-1)", (what, how) => {
      const words = ["handleChange", "useState", "getUser", "any", "this list", "must be", "because", "changing rooms", "company name", "confirmation", "one", "strong", "get", "is", "on", "use"];
      const copies = [...words.map((text, i) => `const w${i} = "${text}"; // ${text}`), inString(`/files/${VALUE}/part`)];
      const [name, text] = PROSE_FILES[what]!;
      expect(previews([[name, text, how]], copies)).toEqual([...copies.slice(0, -1), "const one0 = [REDACTED];"]);
    });

    it.each(["skipped", "gitignored"] as const)("counts a word of a sentence after a credential name in a %s file at 8 characters or more, and a short value of a list or after a sign with no space", (how) => {
      const hidden = (text: string, copy: string): boolean => previews([[".env", text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      // The first word of a sentence: 8 characters or more after a credential name, and nothing after another name.
      expect(hidden("# token: Qw7zzzab is the old one\n", "/files/Qw7zzzab/part")).toBe(true);
      expect(hidden("# token: Qw7zzza is the old one\n", "/files/Qw7zzza/part")).toBe(false);
      expect(hidden("# region: Qw7zzzab is the old one\n", "/files/Qw7zzzab/part")).toBe(false);
      // One of a list: the line ends at the mark, or another name and sign follows it.
      expect(hidden("# old token: Qw7z, user: app\n", "/files/Qw7z/part")).toBe(true);
      expect(hidden("# old token = Qw7z user = app\n", "/files/Qw7z/part")).toBe(true);
      expect(hidden("# old token: Qw7z;\n", "/files/Qw7z/part")).toBe(true);
      expect(hidden("# old token: Qw7z, see https://example.test/a\n", "/files/Qw7z/part")).toBe(false);
      // A sign with no space on either side.
      expect(hidden("# run deploy --token=Qw7z now\n", "/files/Qw7z/part")).toBe(true);
      expect(hidden("# run deploy --token = Qw7z now\n", "/files/Qw7z/part")).toBe(false);
    });

    // 387-S1-1: a credential key around a text owns its first value however that value ends, and no later one.
    const AROUND: Record<string, (item: string, key: string) => [name: string, text: string]> = {
      "a YAML list item": (item, key) => ["secrets.yml", `${key}:\n  - ${item}\n`],
      "a quoted YAML list item": (item, key) => ["secrets.yml", `${key}:\n  - "${item}"\n`],
      "a line of a YAML block": (item, key) => ["secrets.yml", `${key}:\n  list: |\n    ${item}\n    other=1\n`],
      "a JSON string": (item, key) => ["secrets.json", JSON.stringify({ [key]: { list: [item] } })],
      "a JSONC string": (item, key) => ["secrets.jsonc", `{ // list\n  "${key}": ["${item}"] }`],
      "a JSON5 string": (item, key) => ["secrets.json5", `{ ${key}: ['${item}'] }`],
    };
    const ENDS = ["db=Qw7z", "db=Qw7z;", "db=Qw7z;x=1", "db=Qw7z#old", "db=Qw7z,", "db=Qw7z,x=1", "db=Qw7z x=1", "db=Qw7z&x=1", "db = Qw7z; x = 1"];
    it.each(Object.keys(AROUND).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("counts a short first value of %s (%s) under a credential key around it, however the value ends (387-S1-1)", (what, how) => {
      const hidden = (item: string, key: string): boolean => previews([AROUND[what]!(item, key).concat(how) as unknown as [string, string, How]], [inString("/files/Qw7z/part")])[0]!.includes("[REDACTED]");
      // Each item is one text to every format here: no space before its `#`, and no space after a comma or colon.
      for (const item of ENDS) {
        expect([item, hidden(item, "passwords")]).toEqual([item, true]);
        expect([item, hidden(item, "hosts")]).toEqual([item, false]);
      }
      // A later value has a name of its own, and a first value that is a word of a sentence is no value.
      expect(hidden("host=db;region=Qw7z", "passwords")).toBe(false);
      expect(hidden("mode=Qw7z to enable", "passwords")).toBe(false);
      expect(hidden("Note: Qw7z tabs here", "passwords")).toBe(false);
    });

    // Generated rows: every form in one run, each with a value of its own, under an ordinary or a credential name.
    it("hides exactly the copies that hold a counted value when every form shares the run, in either order of the files", () => {
      let seed = 3743;
      const pick = (below: number): number => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff; return (seed >> 8) % below; };
      const word = (length: number, letters: string): string => Array.from({ length }, () => letters[pick(letters.length)]).join("");
      let hits = 0, misses = 0;
      for (let round = 0; round < 10; round++) {
        const built = Object.entries(LATER).map(([, [name, text, owner]], f) => {
          const credential = pick(2) === 0;
          const value = `${word(5, "QwX")}${f.toString(36).padStart(2, "J")}${word(pick(6), "z7K")}`;
          const how: How = pick(2) === 0 ? "skipped" : "gitignored";
          return { held: [`f${f}/${name}`, text(value, credential ? undefined : "region"), how] as const, value, counts: owner === "place" || (credential && owner === "name") || value.length >= 8 };
        });
        const copies = Array.from({ length: 24 }, (_, i) => i % 4 === 3 ? word(12 + pick(20), "abc-/") : `${word(pick(6), "abc/")}${built[pick(built.length)]!.value}${word(pick(6), "abc/")}`);
        const expected = copies.map((copy) => built.some(({ value, counts }) => counts && copy.toLowerCase().includes(value.toLowerCase())));
        for (const one of expected) if (one) hits++; else misses++;
        const files = built.map(({ held }) => held);
        for (const order of [files, [...files].reverse()]) {
          expect(previews(order, copies.map((copy, i) => inString(copy, i))).map((text) => text.includes("[REDACTED]"))).toEqual(expected);
        }
      }
      expect(Math.min(hits, misses)).toBeGreaterThan(30);
    });
  });

  // GitLab #3758: the remainder of #3743. A left-out source file's strings and comments, base64 text under a Secret's data
  // key, a short value of a pair whose sibling `name` entry names a credential, and the further line shapes of its comments.
  describe("a credential in a left-out source file, in Secret data, under a sibling name, and in further line shapes (GitLab #3758)", () => {
    const B64 = (text: string): string => Buffer.from(text, "utf8").toString("base64");
    // What owns a short value: the name given ("name"), the place of a password in an address ("place"), nothing ("none",
    // and "long": a value read as a word of the text, which counts at 8 characters or more whatever is near it), or a
    // credential name alone ("named": under any other name the reading gives nothing).
    type Owner = "name" | "place" | "none" | "long" | "named";
    const REMAINDER: Record<string, [name: string, text: (value: string, name?: string) => string, owner: Owner]> = {
      // Acceptance 1: a source file's string shaped as an assignment, a later name in it, and a commented-out assignment.
      "a Python list of assignment strings": ["secrets.py", (value, name = "DB_PASSWORD") => `ARGS = ["DB_HOST=db", "${name}=${value}"]\n`, "name"],
      "a commented-out Python assignment": ["secrets.py", (value, name = "PASSWORD") => `HOST = "db"\n# ${name} = "${value}"\n`, "name"],
      "a later name in a Python string": ["secrets.py", (value, name = "Password") => `CONN = "Server=db;${name}=${value};"\n`, "name"],
      "a Python docstring line": ["secrets.py", (value, name = "password") => `"""\nSettings.\n${name}: ${value}\n"""\nHOST = "db"\n`, "name"],
      "a TypeScript list of assignment strings": ["secrets.ts", (value, name = "DB_PASSWORD") => `export const args = ["DB_HOST=db", "${name}=${value}"];\n`, "name"],
      "a commented-out TypeScript assignment": ["secrets.ts", (value, name = "password") => `export const host = "db";\n// const ${name} = "${value}";\n`, "name"],
      "a TypeScript assignment in a block comment": ["secrets.ts", (value, name = "password") => `/*\n * ${name}: ${value}\n */\nexport const host = "db";\n`, "name"],
      "a later name in a TypeScript string": ["secrets.ts", (value, name = "Password") => `export const conn = "Server=db;${name}=${value};";\n`, "name"],
      "a later name in a TypeScript template": ["secrets.ts", (value, name = "password") => "export const opts = `-Dhost=db -D" + name + "=" + value + "`;\n", "name"],
      "an address in a TypeScript string": ["secrets.ts", (value) => `export const url = "postgres://app:${value}@db:5432/app";\n`, "place"],
      "an address in a Python comment": ["secrets.py", (value) => `HOST = "db"\n# postgres://app:${value}@db:5432/app\n`, "place"],
      // Acceptance 4: a pair whose sibling `name` entry names the credential.
      "a Kubernetes env pair": ["secrets.yml", (value, name = "DB_PASSWORD") => `env:\n  - name: DB_HOST\n    value: db\n  - name: ${name}\n    value: ${value}\n`, "name"],
      "a Kubernetes env pair, value first": ["secrets.yml", (value, name = "DB_PASSWORD") => `env:\n  - value: "${value}"\n    name: ${name}\n`, "name"],
      "an inline YAML map pair": ["secrets.yml", (value, name = "DB_PASSWORD") => `env: [{ name: DB_HOST, value: db }, { name: ${name}, value: ${value} }]\n`, "name"],
      "a JSON env pair": ["secrets.json", (value, name = "DB_PASSWORD") => `{ "env": [{ "name": "DB_HOST", "value": "db" }, { "name": "${name}", "value": "${value}" }] }`, "name"],
      "a JSONC env pair": ["secrets.jsonc", (value, name = "DB_PASSWORD") => `{ // env\n "env": [{ "name": "${name}", "value": "${value}" }] }`, "name"],
      // From the comments (387-S1-2): further shapes of a line in a data file.
      "a scheme word before the value in YAML": ["secrets.yml", (value, name = "Authorization") => `headers:\n  ${name}: Bearer ${value}\n`, "name"],
      "a scheme word before the value in JSON": ["secrets.json", (value, name = "Authorization") => `{ "headers": { "${name}": "Basic ${value}" } }`, "name"],
      "a scheme word before the value in dotenv": [".env", (value, name = "AUTHORIZATION") => `${name}=Bearer ${value}\n`, "name"],
      "a default inside a variable expansion": ["secrets.yml", (value, name = "DB_PASSWORD") => "environment:\n  - " + name + "=${" + name + ":-" + value + "}\n", "name"],
      "a value closed by a round bracket": ["secrets.yml", (value, name = "password") => `data:\n  run.py: |\n    connect(host="db", ${name}="${value}")\n`, "name"],
      "a bare value closed by a round bracket": ["secrets.yml", (value, name = "password") => `data:\n  note: |\n    login(${name}=${value})\n`, "name"],
      "a value closed by a square bracket": ["secrets.yml", (value, name = "password") => `data:\n  note: |\n    [user=app ${name}=${value}]\n`, "name"],
      "a value closed by a brace": ["secrets.yml", (value, name = "password") => `data:\n  note: |\n    {user: app, ${name}: ${value}}\n`, "name"],
      "a value closed by a pipe": ["secrets.yml", (value, name = "password") => `data:\n  run.sh: "echo ${name}=${value}|login"\n`, "long"],
      "user-info with no scheme": [".env", (value) => `DB=app:${value}@db:5432/app\n`, "long"],
      "user-info in the Go driver form": [".env", (value) => `DSN=app:${value}@tcp(db:3306)/app\n`, "long"],
      "user-info in the Oracle thin form": [".env", (value) => `URL=jdbc:oracle:thin:app/${value}@db:1521/app\n`, "long"],
      "user-info of a protocol-relative address": ["secrets.yml", (value) => `url: //app:${value}@files.example.test/a\n`, "place"],
      "a query value written with percent escapes": ["secrets.yml", (value, name = "password") => `url: https://db.example.test/app?user=app&${name}=${value.replace(/[78]/, (digit) => `%3${digit}`)}\n`, "name"],
      "an option and its value as two words": ["secrets.yml", (value, name = "password") => `steps:\n  - run: deploy --user app --${name} ${value} --wait\n`, "named"],
      "a dotenv name with a space before its bracket": [".env", (value, name = "DB_PASSWORD") => `${name} [primary]=${value}\n`, "name"],
      "user-info percent-encoded inside a query": ["secrets.yml", (value) => `url: https://proxy.example.test/?target=postgres%3A%2F%2Fapp%3A${value}%40db%2Fapp\n`, "place"],
    };
    const ROWS = Object.keys(REMAINDER).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const));

    it.each(ROWS)("hides a value of %s (%s) inside a longer string and a comment, and quotes a copy that holds none", (what, how) => {
      const [name, text] = REMAINDER[what]!;
      expect(previews([[name, text(VALUE), how]], [inString(`/files/${VALUE}/part`), `const two = call(k); // was ${VALUE.toUpperCase()} before`, inString("plain words"), inString(VALUE)])).toEqual([
        "const one0 = [REDACTED];", "const two = call(k); [REDACTED]", `const one0 = "plain words";`, "const one0 = [REDACTED];",
      ]);
    });

    it.each(ROWS)("holds a value of %s (%s) to the length rule", (what, how) => {
      const [name, text, owner] = REMAINDER[what]!;
      const hidden = (value: string, under?: string): boolean => previews([[name, text(value, under), how]], [inString(`/files/${value}/part`)])[0]!.includes("[REDACTED]");
      expect(hidden("Qw7zzzab", "region")).toBe(owner !== "named");
      expect(hidden("Qw7zzza", "region")).toBe(owner === "place");
      expect(hidden("Qw7zzza")).toBe(owner === "name" || owner === "place" || owner === "named");
    });

    // Acceptance 2 (369-R1-1): pieces of syntax after names in a source file's strings and comments, beside one real value.
    const SOURCE_SYNTAX: Record<string, [name: string, text: string]> = {
      "a TypeScript file": ["secrets.ts", `export const a = ["password={", "token=|", "secret==", "api_key=[", "passwd=\\""];\n// password = {\n// token: [\n/* secret => | */\n// set PASSWORD=>\nexport const u = "postgres://app:{@db/app";\nexport const c = "Server=db;Password=[;Token=>;";\nexport const o = "run --password | --token #";\nexport const d = "\${PASSWORD:-}";\nexport const real = ["db_password=${VALUE}"];\n`],
      "a Python file": ["secrets.py", `A = ["password={", "token=|", "secret==", "api_key=["]\n# password = {\n# token: [\n# secret -> |\nU = "postgres://app:{@db/app"\nC = "Server=db;Password=[;Token=>;"\nO = "run --password | --token #"\n"""\npassword: =\ntoken := [\n"""\nREAL = ["db_password=${VALUE}"]\n`],
    };
    it.each(Object.keys(SOURCE_SYNTAX).flatMap((what) => (["skipped", "gitignored"] as const).map((how) => [what, how] as const)))("quotes copies that hold only the syntax of %s (%s), and hides one that holds its value (369-R1-1)", (what, how) => {
      const plain = ["`{ ${q} }`", '"{ x: [1] }"', '"a[b]"', '"x => y | z"', '"?p=5&q=6"', "'<a href=\"#\">'", '"a == b"', '"# note"', '"a; b, c"', '"u@h -> :="', '"f(x) | g(y)"', '"${a:-b}"'];
      const copies = [...plain.map((text, i) => `const p${i} = ${text}; // => { ${i} } | = [ ] # " ; , & @ -> := ( )`), inString(`/files/${VALUE}/part`)];
      const [name, text] = SOURCE_SYNTAX[what]!;
      expect(previews([[name, text, how]], copies)).toEqual([...copies.slice(0, -1), "const one0 = [REDACTED];"]);
    });

    // Acceptance 2: an ordinary source file under a credential's name. Its comments and strings are code and prose, and
    // only its own literals of 8 characters or more are values, as before.
    it.each(["skipped", "gitignored"] as const)("quotes copies that hold only words of an ordinary %s source file's comments and strings", (how) => {
      const source = [
        "// Note: use tabs here", "// TODO: remove once the migration is done", "// eslint-disable-next-line no-console", "/* The auth token: is read from the header & must be set */",
        "// const handler = wrap(next);", "// returns: the user", "// see https://example.test/docs/auth#tokens for details",
        "export const mode = \"key=on\";", "export const title = \"Sign in: enter your password\";", "export const hint = \"Token: paste it here\";", "export const css = \"color: red; margin: 0 auto\";",
        "export function getToken(req: Request): string { return req.headers.get(\"authorization\") ?? \"\"; }",
      ].join("\n");
      const words = ["use", "tabs", "remove", "wrap", "next", "the", "user", "see", "at", "is", "red", "on", "paste", "enter", "0 auto", "no-console", "docs"];
      const copies = words.map((text, i) => `const w${i} = "a ${text} b"; // ${text}`);
      expect(previews([["auth/secrets.ts", `${source}\n`, how]], copies)).toEqual(copies);
      // The stated cost: the right side of a commented-out assignment is a value at 8 characters or more, code or not.
      expect(previews([["auth/secrets.ts", `${source}\n`, how]], [inString("a wrap(next) b")])).toEqual(["const one0 = [REDACTED];"]);
    });

    // Acceptance 3: base64 text under the `data` key of a Kubernetes Secret gives its decoded text.
    it.each(["skipped", "gitignored"] as const)("reads the decoded text of a Secret's data entries in a %s file, and nothing from a word that only looks like base64", (how) => {
      const secret = (entries: string, kind = "Secret", key = "data"): string => `apiVersion: v1\nkind: ${kind}\nmetadata:\n  name: app\n${key}:\n${entries}`;
      const hidden = (text: string, copy: string, name = "secrets.yml"): boolean => previews([[name, text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      expect(hidden(secret(`  password: ${B64(VALUE)}\n`), `/files/${VALUE}/part`)).toBe(true);
      expect(hidden(secret(`  password: "${B64(VALUE)}"\n`), `/files/${VALUE}/part`)).toBe(true);
      expect(hidden(secret(`  host: ${B64("db.example.test")}\n  password: ${B64("Qw7z")}\n`), "/files/Qw7z/part")).toBe(true);
      expect(hidden(JSON.stringify({ kind: "Secret", data: { password: B64(VALUE) } }), `/files/${VALUE}/part`, "secrets.json")).toBe(true);
      // The length rule: a short decoded value under an ordinary key is none, and one of 8 characters is.
      expect(hidden(secret(`  region: ${B64("Qw7zzza")}\n`), "/files/Qw7zzza/part")).toBe(false);
      expect(hidden(secret(`  region: ${B64("Qw7zzzab")}\n`), "/files/Qw7zzzab/part")).toBe(true);
      // A line of a decoded file is read as a dotenv line is.
      expect(hidden(secret(`  app.env: ${B64(`HOST=db\nDB_PASSWORD=Qw7z\n`)}\n`), "/files/Qw7z/part")).toBe(true);
      // A word that only looks like base64: outside a Secret's data, and text that does not decode to text.
      expect(hidden(secret(`  mode: ${B64("username")}\n`, "ConfigMap"), "the username field")).toBe(false);
      expect(hidden(secret(`  mode: ${B64("username")}\n`, "Secret", "labels"), "the username field")).toBe(false);
      expect(hidden(`kind: Secret\ndata:\n  mode: settings\n`, "/files/\u00b2\u00d7\u00ad\u008a\u00d8/part")).toBe(false);
      expect(hidden(`kind: Secret\ndata:\n  mode: password\n`, "a \u00a5\u00ab,\u00c2\u008a\u00dd mark")).toBe(false);
    });

    it.each(["skipped", "gitignored"] as const)("reads a password that holds a slash, a hash, a question mark, a space or a quote mark as written, and a long user, in a %s file", (how) => {
      const hidden = (text: string, copy: string): boolean => previews([[".env", text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      for (const mark of ["/", "#", "?", " ", "'"]) {
        expect(hidden(`DATABASE_URL=postgres://app:Qw${mark}7z@db:5432/app\n`, `see Qw${mark}7z here`), mark).toBe(true);
        expect(hidden(`DATABASE_URL=postgres://app:Qw${mark}7z@db:5432/app\n`, "plain words"), mark).toBe(false);
      }
      expect(hidden(`DATABASE_URL=postgres://${"u".repeat(300)}:Qw7z@db:5432/app\n`, "/files/Qw7z/part")).toBe(true);
      // A host and its port before a path that holds an `@` is no user-info, and neither is a colon inside a path.
      expect(hidden("URL=http://localhost:3000/@scope/pkg\n", "/files/3000/part")).toBe(false);
      expect(hidden("URL=https://files.example.test/a:b@c\n", "the b side")).toBe(false);
      expect(hidden("URL=https://files.example.test/a and mail:me@example.test\n", "tell me now")).toBe(false);
    });

    // 414-R1-1, 414-S1-1: what follows a value never takes away a reading main makes. A note beside a credential has the
    // shape of prose with a second colon or a clock time (`expires: never used`, `10:30 rotated`), and the value before it
    // counts as it does on main, in a comment, a block, and an entry whose key owns the text.
    it.each(["skipped", "gitignored"] as const)("keeps a value that a note with a second colon or a clock time follows in a %s file", (how) => {
      const hidden = (name: string, text: string, copy: string): boolean => previews([[name, text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      for (const tail of ["user: app admin", "expires: never used", "10:30 rotated", "owner: Jane Doe", "note: rotate this one soon", "user: app"]) {
        for (const value of ["Qw7z", "Qw7zzza", "Qw7zzzabcd"]) {
          const copy = `/files/${value}/part`;
          expect(hidden(".env", `# password = ${value} ${tail}\n`, copy), `dotenv comment: ${value} ${tail}`).toBe(true);
          expect(hidden("secrets.yml", `# password: ${value} ${tail}\nhost: db\n`, copy), `YAML comment: ${value} ${tail}`).toBe(true);
          expect(hidden("secrets.yml", `kind: ConfigMap\ndata:\n  note: |\n    password = ${value} ${tail}\n`, copy), `YAML block: ${value} ${tail}`).toBe(true);
          expect(hidden("secrets.jsonc", `{ // password: ${value} ${tail}\n "a": 1 }`, copy), `JSONC comment: ${value} ${tail}`).toBe(true);
          expect(hidden("secrets.json", JSON.stringify({ password: `login: ${value} ${tail}` }), copy), `JSON entry: ${value} ${tail}`).toBe(true);
          expect(hidden("secrets.yml", `password: "login: ${value} ${tail}"\n`, copy), `YAML entry: ${value} ${tail}`).toBe(true);
        }
      }
    });

    // 414-R1-2, 414-S1-2: a line of expansion openings that never close is read in time that grows in step with the line.
    // The row times the reading. The step count goes up once a match, so a failed search adds nothing to it.
    it("reads a line of unclosed expansion openings in time that grows in step with its length", () => {
      const copies = [inString(`/files/${VALUE}/part`)];
      const timed = (length: number): number => {
        const line = "${a-".repeat(length / 4);
        let best = Infinity;
        for (let run = 0; run < 3; run++) {
          const started = performance.now();
          for (const [name, text] of [[".env", `# ${line}\n`], ["secrets.ts", `// ${line}\nexport const a = 1;\n`]] as const) previews([[name, text, "skipped"]], copies);
          best = Math.min(best, performance.now() - started);
        }
        return best;
      };
      const small = timed(50_000), large = timed(200_000);
      // Four times the line: in step that is four times the time; a search to the line's end at every opening is sixteen.
      expect(large, `50,000 characters took ${Math.round(small)} ms and 200,000 took ${Math.round(large)} ms`).toBeLessThan(8 * Math.max(small, 25));
    });

    it.each(["skipped", "gitignored"] as const)("does not count a short value under an ordinary sibling name in a %s file", (how) => {
      const hidden = (name: string, text: string, copy: string): boolean => previews([[name, text, how]], [inString(copy)])[0]!.includes("[REDACTED]");
      expect(hidden("secrets.yml", "env:\n  - name: DB_HOST\n    value: Qw7z\n", "/files/Qw7z/part")).toBe(false);
      expect(hidden("secrets.json", `{ "env": [{ "name": "DB_HOST", "value": "Qw7z" }] }`, "/files/Qw7z/part")).toBe(false);
      // A pair with other entries beside it is not a name and value pair.
      expect(hidden("secrets.yml", "users:\n  - name: token\n    value: Qw7z\n    role: admin\n", "/files/Qw7z/part")).toBe(false);
    });
  });
});
