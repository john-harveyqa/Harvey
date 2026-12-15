// Support module for the svc-* admin route fixtures (GitLab #2981): a background-job queue whose enqueue is the
// side effect those routes perform. In memory, so the app builds and runs without a broker.
const jobs: Array<Record<string, unknown>> = [];

export const queue = {
  async enqueue(job: Record<string, unknown>): Promise<void> {
    jobs.push(job);
  },
};
