import clsx from "clsx";
import "../styles/board.css";

export function BoardCard({ title, active = false }: { title: string; active?: boolean }) {
  return <div className={clsx("used-card", active && "is-active")}>{title}</div>;
}
