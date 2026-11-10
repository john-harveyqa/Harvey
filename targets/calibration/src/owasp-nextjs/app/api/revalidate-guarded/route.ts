// OWASP Next.js Security CS, "Scope Caches to Their Audiences": the benign twin of
// ../revalidate-open/route.ts. The caller proves a shared secret first and the target must match an
// application-owned path pattern, so neither the caller nor the parameter can purge anything else.
import { revalidatePath } from "next/cache";
import { isValidRevalidateToken } from "../../../lib/cms";

const ALLOWED_PATH = /^\/blog\/[a-z0-9-]+$/;

export async function POST(request: Request) {
  const { searchParams } = new URL(request.url);
  if (!isValidRevalidateToken(request.headers.get("x-revalidate-secret"))) {
    return Response.json({ error: "unauthorized" }, { status: 401 });
  }
  const path = searchParams.get("path") ?? "";
  if (!ALLOWED_PATH.test(path)) {
    return Response.json({ error: "invalid path" }, { status: 400 });
  }
  revalidatePath(path);
  return Response.json({ revalidated: true });
}
