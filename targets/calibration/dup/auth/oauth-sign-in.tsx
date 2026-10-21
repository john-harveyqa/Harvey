// #1402 negative control — M4-N-DIV-PROVIDER-PARAM.
// The carbon login.tsx shape: one sign-in handler per identity provider, each the same
// signInWithOAuth call parameterised by the provider id, and the Azure copy passing one
// provider-specific option (`scopes`). That is configuration, not a check that drifted. The
// near-miss pass spares a pair only when the substituted literals are OAuth provider ids in
// `provider:` position and at most one property was added inside that provider's own options —
// so a tenant-column swap (M4-P-DIVERGED-TENANT) or a provider swapped for a local strategy still
// fires.
import { authClient } from "./auth-client-shim";
import { toast } from "./toast-shim";

export function SocialSignIn({ returnTo }: { returnTo?: string }) {
  const onSignInWithGoogle = async () => {
    const { error } = await authClient.auth.signInWithOAuth({
      provider: "google",
      options: {
        redirectTo: `${window.location.origin}/auth/callback${returnTo ? `?returnTo=${returnTo}` : ""}`,
      },
    });
    if (error) {
      toast.error(error.message);
    }
  };

  const onSignInWithAzure = async () => {
    const { error } = await authClient.auth.signInWithOAuth({
      provider: "azure",
      options: {
        scopes: "email",
        redirectTo: `${window.location.origin}/auth/callback${returnTo ? `?returnTo=${returnTo}` : ""}`,
      },
    });
    if (error) {
      toast.error(error.message);
    }
  };

  return (
    <div>
      <button onClick={onSignInWithGoogle}>Continue with Google</button>
      <button onClick={onSignInWithAzure}>Continue with Microsoft</button>
    </div>
  );
}
