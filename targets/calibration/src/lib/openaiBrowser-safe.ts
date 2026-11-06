import "server-only";
import OpenAI from "openai";

// TRUE NEGATIVE (N-LLM-SERVER-ONLY-TWIN, GitLab #1090): the benign twin of src/lib/openaiBrowser.ts
// for harvey-dangerously-allow-browser. The same OpenAI client, constructed on the server from a
// server-side secret with NO dangerouslyAllowBrowser flag — the SDK refuses to run in a browser
// without it, which is the whole point. The rule matches only the literal `dangerouslyAllowBrowser: true`.
export const ai = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
});
