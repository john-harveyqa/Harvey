'use client';

// TRUE NEGATIVE for harvey-secret-in-router-state (GitLab #1515). Router state carrying what it is
// meant for: where the user came from, a session id, an OAuth `code`, and names that only CONTAIN a
// vocabulary word without it being a word of the key. The url-param rule's vocabulary deliberately
// leaves `session` and `code` out, and this keeps the state rule's copy of it honest.

import { Link, useLocation, useNavigate } from "react-router-dom";

export function useReturnTo() {
  const navigate = useNavigate();
  const location = useLocation();
  return (sessionId: string, code: string) => {
    navigate("/dashboard", { state: { from: location.pathname, sessionId, code } });
  };
}

export function TokenizerSettings({ secretary }: { secretary: string }) {
  return (
    <Link to="/settings" state={{ tokenizer: "wordpiece", secretary, passwordlessEnabled: true }}>
      Settings
    </Link>
  );
}
