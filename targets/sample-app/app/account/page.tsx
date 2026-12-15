import { cookies } from "next/headers";

export const dynamic = "force-static";

// PLANT: the page is forced static and reads the session cookie, so one visitor's rendering can be served to the next.
export default function AccountPage() {
  const session = cookies().get("session");
  return <p>{session ? "signed in" : "signed out"}</p>;
}
