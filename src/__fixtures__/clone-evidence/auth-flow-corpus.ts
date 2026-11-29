// GitLab #2330, 383-R4-1: clone fragments of the kind an application's sign-in code produces, none holding a secret.
// src/clone-evidence.test.ts measures how many keep a quoted preview, so a rule that withholds the text of ordinary
// auth-flow code fails there. Fragments start where jscpd starts a clone: at a statement, a tag, or partway through one.
export const AUTH_FLOW_CORPUS: ReadonlyArray<readonly [format: string, fragment: string]> = [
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
