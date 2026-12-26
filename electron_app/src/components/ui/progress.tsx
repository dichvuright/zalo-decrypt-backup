import { cn } from "@/lib/utils";

export interface ProgressProps {
  value?: number | null;
  max?: number;
  label: string;
  className?: string;
}

export function Progress({ value, max = 100, label, className }: ProgressProps) {
  const isDeterminate = typeof value === "number" && Number.isFinite(value);
  const clamped = isDeterminate ? Math.max(0, Math.min(max, value)) : undefined;

  return (
    <progress
      aria-label={label}
      max={max}
      value={clamped}
      className={cn("zkc-progress", className)}
    />
  );
}
