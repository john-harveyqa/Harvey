import "server-only";
import jwt from "jsonwebtoken";
import { NextResponse, type NextRequest } from "next/server";

// The ledger sub-app's middleware has the verify-or-deny SHAPE (a session cookie read, then a try
// whose catch returns 403), but the call in the try is jwt.decode, given the secret as if it were
// verify: decode parses the token without checking its signature, so anyone can mint a cookie it
// accepts. It is the control
// N-MW-SOLE-AUTHZ-DECODE-NOT-VERIFY (GitLab #1001) relies on: the verifier must be jsonwebtoken's
// verify or jose's jwtVerify, never any call that happens to sit in the try.
export function middleware(req: NextRequest) {
  const token = req.cookies.get("ledger_session")?.value ?? "";
  try {
    jwt.decode(token, process.env.JWT_SECRET);
  } catch {
    return new NextResponse("Forbidden", { status: 403 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
