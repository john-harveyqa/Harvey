'use client';

// OWASP React Security CS (merged, PR #2196), Sensitive Data Exposure: "Keep Sensitive Data Out of
// URLs". The merged sheet adds that router location `state` is not a hiding place: React Router
// documents it as `history.state`, so it persists in session history across reloads and is readable
// by any script on the page. The pinned revision only warned about the query string.

import { useNavigate } from "react-router-dom";

export function useVerifyRedirect() {
  const navigate = useNavigate();
  return (passwordResetToken: string) => {
    navigate("/verify", { state: { passwordResetToken } });
  };
}