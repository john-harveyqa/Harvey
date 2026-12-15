declare function getTasks(): { id: string }[];
declare function use(task: { id: string }): void;

export function load(): void {
  // fetch the tasks
  const tasks = getTasks();
  // iterate the rows
  for (const t of tasks) use(t);
}
