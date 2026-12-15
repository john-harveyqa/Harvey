"use client";

function createTelemetryClient(options: { endpoint: string }) {
  return { send: (event: string) => fetch(options.endpoint, { method: "POST", body: event }).catch(() => undefined) };
}

// PLANT: the production telemetry endpoint is a literal in a client component, so a staging build reports to production.
export const telemetryClient = createTelemetryClient({
  endpoint: "https://telemetry.prod.tideboard-platform.com/ingest",
});

export function TelemetryPanel() {
  return <button onClick={() => telemetryClient.send("panel-opened")}>Report</button>;
}
