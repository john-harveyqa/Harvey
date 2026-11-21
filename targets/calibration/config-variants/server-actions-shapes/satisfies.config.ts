// GitLab #1900, MR !287 fix round 2 (287-R1-1). PLANTED BUG (P-SERVERACTIONS-ORIGIN-WILD-SATISFIES): a typed
// next.config.ts holds the Server Actions options in a `satisfies` constant. The round-1 serverActions scope
// did not read it and dropped this High row that main reported.
import type { NextConfig } from "next";

const serverActions = { allowedOrigins: ["*"] } satisfies NonNullable<NextConfig["experimental"]>["serverActions"];

const nextConfig: NextConfig = { experimental: { serverActions } };

export default nextConfig;
