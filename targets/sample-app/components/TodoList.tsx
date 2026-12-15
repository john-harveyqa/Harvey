interface Todo {
  id: string;
  label: string;
}

export function TodoList({ todos }: { todos: Todo[] }) {
  return (
    <ul>
      {todos.map((todo, i) => (
        <li key={i}>{todo.label}</li>
      ))}
    </ul>
  );
}
