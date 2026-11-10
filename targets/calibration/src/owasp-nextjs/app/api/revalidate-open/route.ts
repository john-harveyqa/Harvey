// OWASP Next.js Security CS, "Scope Caches to Their Audiences": "Treat cache invalidation as a mutation
// capability. Authenticate and authorize callers, derive the invalidation target from an authorized
// object or validate it against constrained application-owned path and tag patterns." This handler
// lets any anonymous caller purge any path or tag, including a global one.
import { revalidatePath, revalidateTag } from "next/cache";

export async function POST(request: Request) {
  const { searchParams } = new URL(request.url);
  const path = searchParams.get("path");
  const tag = searchParams.get("tag");
  if (path) revalidatePath(path);
  if (tag) revalidateTag(tag);
  return Response.json({ revalidated: true });
}
