'use client';

// TRUE NEGATIVE (N-OWASP-REACT-RESOURCE-URL-SETTINGS-GET, GitLab #1595): the dashboard URL is read from
// an application settings store with `.get(...)`. The value is operator configuration, not the page
// address, so the rule's "taken from the page's own address" claim would be false here.

interface SettingsStore {
  get(key: "dashboardUrl" | "reportUrl"): string;
}

export function DashboardEmbed({ settings }: { settings: SettingsStore }) {
  return <iframe src={settings.get("dashboardUrl")} title="dashboard" />;
}
