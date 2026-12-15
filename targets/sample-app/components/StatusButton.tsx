interface Props {
  active: boolean;
  disabled: boolean;
}

export function StatusButton({ active, disabled }: Props) {
  return (
    <button
      className={["btn", active && "btn-active", disabled && "btn-disabled"].filter(Boolean).join(" ")}
      disabled={disabled}
    />
  );
}
