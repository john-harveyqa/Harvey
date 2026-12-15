import OpenAI from "openai";

// PLANTED BUG: the canonical no-code "the AI key is in the
// bundle" footgun. The SDK requires dangerouslyAllowBrowser: true to run client-side precisely
// because doing so exposes the API key to every visitor (it is inlined into the bundle as a NEXT_PUBLIC_ value). harvey-dangerously-allow-browser → high. This is nocode-rescue #2 (browser LLM key).
export const ai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY ?? "",
  dangerouslyAllowBrowser: true,
});
