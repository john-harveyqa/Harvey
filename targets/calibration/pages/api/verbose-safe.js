// TRUE NEGATIVE (N-GENERIC-ERROR-TWIN, GitLab #1090): the benign twin of pages/api/verbose.js for
// harvey-verbose-error. The same handler and the same catch, but the stack goes to the server log
// and the client receives a generic message. The rule matches `.stack` or `error: err.message`
// in a RESPONSE position; logging the stack is the normal thing to do and must not fire.
export default async function handler(req, res) {
  try {
    await doWork(req.body);
    res.status(200).json({ ok: true });
  } catch (err) {
    console.error("doWork failed", err.stack);
    res.status(500).json({ ok: false, error: "Something went wrong" });
  }
}
