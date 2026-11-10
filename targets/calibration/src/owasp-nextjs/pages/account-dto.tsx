// OWASP Next.js Security CS, "Control Data Crossing into the Browser": the benign twin of
// account-record.tsx. getServerSideProps builds an explicit DTO, so only the fields the page renders
// reach the initial HTML.
import { getSession } from "../lib/session";
import { db } from "../lib/db";

export async function getServerSideProps(context: { req: unknown }) {
  const session = await getSession(context.req);
  const user = await db.user.findUnique({ where: { id: session.user.id, tenantId: session.tenantId } });
  return { props: { account: { displayName: user.displayName, plan: user.plan } } };
}

export default function Account({ account }: { account: { displayName: string } }) {
  return <h1>{account.displayName}</h1>;
}
