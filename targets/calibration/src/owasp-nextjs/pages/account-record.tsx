// OWASP Next.js Security CS, "Control Data Crossing into the Browser": "Treat values returned in the
// `props` from getServerSideProps as visible to that page's browser", and "Do not pass ORM records
// ... merely because they are available". The whole row, with its password hash, becomes page props.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function getServerSideProps(context: { req: unknown }) {
  const session = await getSession(context.req);
  const user = await db.user.findUnique({ where: { id: session.user.id, tenantId: session.tenantId } });
  return { props: { user } };
}

export default function Account({ user }: { user: { displayName: string } }) {
  return <h1>{user.displayName}</h1>;
}
