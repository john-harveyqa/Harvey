import { cookies } from "next/headers";

// PLANTED BUG (blocking waterfall): a dynamic read plus real async work with no Suspense boundary, so the whole route
// waits on the slow fetch. The feed's base URL comes from the environment and a failed fetch still renders.
export default async function FeedPage() {
  const token = cookies().get("t");
  let status: number | string = "offline";
  try {
    const data = await fetch(`${process.env.FEED_API_URL ?? process.env.NEXT_PUBLIC_SUPABASE_URL ?? "http://127.0.0.1:9"}/feed`);
    status = data.status;
  } catch {
    status = "offline";
  }

  return (
    <div>
      {token?.value} {status}
    </div>
  );
}
