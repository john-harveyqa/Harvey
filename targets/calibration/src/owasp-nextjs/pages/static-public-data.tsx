// OWASP Next.js Security CS, "Scope Caches to Their Audiences": the benign twin of
// static-private-data.tsx. getStaticProps serves a published product list that every visitor may read.
import { db } from "../lib/db";

export async function getStaticProps() {
  const plans = await db.plan.findMany({ where: { published: true }, select: { name: true, price: true } });
  return { props: { plans }, revalidate: 3600 };
}

export default function Pricing({ plans }: { plans: unknown[] }) {
  return <p>{plans.length} plans</p>;
}
