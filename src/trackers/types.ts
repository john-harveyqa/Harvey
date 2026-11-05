// Tracker publishing layer (issue #22): one interface, three adapters (GitHub, Jira Cloud,
// Azure DevOps) that the epic/story builder (#21) and the fix-implementation system (#23)
// publish through. The interface is deliberately tracker-agnostic — no GitHub-only assumptions
// leak into its shape — so a caller can swap adapters without changing call sites.
//
// Credential contract (the security-relevant core — see each adapter and credentials.test.ts):
//   - Adapters receive a PAT/OAuth token as an injected config field at construction time,
//     sourced from the CALLER's own per-engagement secret store (.env/vault/keychain). This
//     module does NOT implement persistence or a secret store of its own.
//   - The raw token is never persisted, logged, serialized, or put into an error message.
//     Secrets are held in private class fields (#token) so they never appear in JSON.stringify
//     output, and the shared request helper's errors carry only method/url/status/response-body.

export interface CreatedRef {
  id: string; // the tracker-native id the other methods accept: issue number, issue key, work-item id
  url: string; // canonical web URL of the created item
}

export interface AttachedRef {
  url: string; // canonical URL of the attached/committed brief
}

// Epics and stories take the same creation payload; createStory additionally links to an epic.
export interface ItemInput {
  title: string;
  description: string; // markdown
}

// Minimal patch payload for updateStory: only the fields the epic-builder's publish orchestrator
// needs to touch after creation. Omitted fields are left untouched by the adapter.
export interface UpdateStoryPatch {
  // Append once to the current remote description, preserving client edits on retry.
  appendBody?: string;
  body?: string;
  labels?: string[];
}

// Fix-verification write-back (#883): the narrow surface the gate needs to close the loop on a
// ticket findings-to-tickets filed — find it by its stable marker, note the verification outcome,
// and move its state. Kept separate from Tracker so the filing surface's existing implementations
// and test fakes don't grow methods they never call; the five real adapters implement both.
export type TicketState = "closed" | "reopened";

export interface TicketWriteback {
  findByMarker(marker: string): Promise<CreatedRef | null>;
  // Append a comment/discussion entry — the non-clobbering write path (updateStory replaces the
  // body, which would destroy client edits; a verification note must never do that).
  addComment(id: string, body: string): Promise<void>;
  // Move the ticket to a done-type state ("closed") or back to an open/todo-type state
  // ("reopened"). Adapters whose tracker has no universal state names (Jira transitions, Linear
  // workflow states, Azure process templates) resolve the concrete state at call time and THROW
  // when none is available — a ticket that cannot be transitioned is a loud failure, never a
  // silently-skipped close.
  transitionState(id: string, to: TicketState): Promise<void>;
}

export interface Tracker {
  // Repair metadata after a prior create succeeded. Preserve client descriptions and labels.
  completeStory?(id: string, input: ItemInput, labels: string[], epicId?: string): Promise<void>;
  createEpic(input: ItemInput): Promise<CreatedRef>;
  createStory(input: ItemInput, epicId: string): Promise<CreatedRef>;
  setLabels(id: string, labels: string[]): Promise<void>;
  setEstimate(id: string, estimate: number): Promise<void>;
  attachBrief(id: string, briefMarkdown: string): Promise<AttachedRef>;
  // Some trackers upload bytes and link them to the ticket in separate remote writes. When the
  // upload is durable but the link is not, the publisher persists the upload receipt and resumes
  // only this relation operation. Adapters with atomic attachment writes omit this method.
  completeAttachment?(id: string, attached: AttachedRef): Promise<void>;
  // Idempotency recovery (#50, design §8.2 mechanism 2): look up an item already created by a
  // prior run via the hidden marker the epic-builder stamps into every created body (see
  // publish.ts `marker()`). Returns null on no match — never throws for "not found".
  findByMarker(marker: string): Promise<CreatedRef | null>;
  // Update an existing story's body and/or labels (#50). Needed because the implementation
  // brief's URL is only known after createStory returns, so the brief link is pushed into the
  // body with a follow-up updateStory call rather than being included at creation time.
  updateStory(id: string, patch: UpdateStoryPatch): Promise<void>;
  // Current description text, for callers that must read what a ticket says before deciding whether
  // it covers a finding (GitLab #1464). Optional on the type; a caller that needs it treats an
  // adapter without it as "unknown" and does not guess.
  readBody?(id: string): Promise<string | undefined>;
}
