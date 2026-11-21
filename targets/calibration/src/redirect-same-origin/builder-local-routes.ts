// Support module for the GitLab #1875 rows: builders that build their value in a function-local binding,
// shaped like carbon's apps/erp/app/utils/path.ts `operationLabelsPdf`. `labels` is same-origin: its local
// `url` begins with the module const `/file` and is only ever read. The other two are not: one assigns a
// parameter to the local, one reassigns the local inside a nested function.
const file = "/file";

export const localRoutes = {
  to: {
    labels: (id: string, { size }: { size?: string } = {}) => {
      let url = `${file}/operation/${id}/labels.pdf`;
      const params = new URLSearchParams();
      if (size) params.append("size", size);
      const queryString = params.toString();
      return queryString ? `${url}?${queryString}` : url;
    },
    returnTo: (id: string, target?: string) => {
      let url = `${file}/operation/${id}`;
      if (target) url = target;
      return url;
    },
    deferred: (id: string, target: string) => {
      let url = `${file}/operation/${id}`;
      const replace = () => {
        url = target;
      };
      replace();
      return url;
    },
  },
};
