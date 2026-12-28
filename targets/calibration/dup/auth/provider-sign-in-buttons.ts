// M4-N-DIV-PROVIDER-LABEL, the harmless twin of M4-P-DUPD-NOTICE-TEXT: one sign-in control per
// identity provider (the documented shape of GitLab#1803). The two differ in the provider id passed
// to signIn and in texts that name that provider, so the pass reports nothing for them.
import { signIn } from "./login-shim";

export function startGithubSignIn(callbackUrl: string, setPending: (label: string) => void) {
  setPending("Redirecting to github");
  const options = { callbackUrl, redirect: true };
  void signIn("github", options);
  return { label: "Continue with github", disabled: false };
}

export function startGoogleSignIn(callbackUrl: string, setPending: (label: string) => void) {
  setPending("Redirecting to google");
  const options = { callbackUrl, redirect: true };
  void signIn("google", options);
  return { label: "Continue with google", disabled: false };
}
