// Helper for N-SSR-SANITIZER-INSTANCE-MODULE-DOM-TWIN (GitLab !260 260-R1-5): a server DOM window
// built once and shared, the way an app keeps its jsdom setup out of each component.

import { JSDOM } from "jsdom";

export const serverWindow = new JSDOM("").window;
