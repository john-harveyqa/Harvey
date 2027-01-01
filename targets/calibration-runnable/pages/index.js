export default function Home() {
  return (
    <main style={{ fontFamily: "system-ui", maxWidth: 640, margin: "3rem auto", padding: "0 1rem" }}>
      <h1>Calibration target, runnable twin</h1>
      <p style={{ color: "#b00", fontWeight: 600 }}>
        INTENTIONALLY VULNERABLE. Do not deploy or expose this app. It exists only so the Harvey
        pen-test stand-up has an app it can install, build and boot. See README.md.
      </p>
    </main>
  );
}
