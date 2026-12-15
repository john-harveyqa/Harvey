import { cookies } from "next/headers";

// A dynamic read plus real async work with no Suspense boundary: the whole route blocks on the slow fetch.
export default async function FeedPage() {
  const token = cookies().get("t");
  const data = await fetch("https://api.example.test/feed");

  return (
    <div>
      {token?.value} {data.status}
    </div>
  );
}
