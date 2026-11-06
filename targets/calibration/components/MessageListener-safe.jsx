import { useEffect, useState } from "react";

// TRUE NEGATIVE (N-MESSAGE-ORIGIN-CHECKED-TWIN, GitLab #1090): the benign twin of
// components/MessageListener.jsx for harvey-postmessage-no-origin. The same 'message' listener,
// but the callback compares event.origin to the one trusted host before touching event.data. The
// rule's metavariable-regex matches a callback with NO `.origin` reference; this one has it.
const SSO_ORIGIN = "https://sso.example.com";

export function ThemeSyncSafe() {
  const [theme, setTheme] = useState("light");
  useEffect(() => {
    window.addEventListener("message", (e) => {
      if (e.origin !== SSO_ORIGIN) return;
      setTheme(e.data.theme);
    });
  }, []);
  return <div data-theme={theme} />;
}
