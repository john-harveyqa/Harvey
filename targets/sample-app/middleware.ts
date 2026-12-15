import { jwtVerify } from "jose";
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// Gate for the admin area: verifies the session token's signature and answers 403 to anyone who is not an admin.
export async function middleware(req: NextRequest) {
  const token = req.cookies.get("session")?.value ?? "";
  let role: unknown;
  try {
    const { payload } = await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET ?? ""), { algorithms: ["HS256"] });
    role = payload.role;
  } catch {
    return new NextResponse("Forbidden", { status: 403 });
  }
  if (role !== "admin") return new NextResponse("Forbidden", { status: 403 });

  // Asks the auth service whether the token was revoked, on every matched request.
  const revoked = await fetch("https://auth.example.test/introspect", { method: "POST", body: JSON.stringify({ token }) });
  if (!revoked.ok) return NextResponse.redirect(new URL("/", req.url));
  return NextResponse.next();
}

// Only the admin area is gated. API routes are not covered by this matcher.
export const config = {
  matcher: ["/admin/:path*"],
};
