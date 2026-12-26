import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const alertVariants = cva(
  "relative w-full rounded-lg border p-3.5 text-xs sm:text-sm min-w-0 flex items-start gap-3",
  {
    variants: {
      variant: {
        default: "bg-[var(--surface)] border-[var(--border)] text-[var(--fg)]",
        success:
          "bg-[var(--success-bg)] border-[var(--success-border)] text-[var(--success-fg)]",
        warning:
          "bg-[var(--warning-bg)] border-[var(--warning-border)] text-[var(--warning-fg)]",
        destructive:
          "bg-[var(--destructive-bg)] border-[var(--destructive-border)] text-[var(--destructive-fg)]",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

export interface AlertProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof alertVariants> {}

export function Alert({ className, variant, ...props }: AlertProps) {
  return <div role="status" className={cn(alertVariants({ variant }), className)} {...props} />;
}

export function AlertTitle({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return <h3 className={cn("font-semibold leading-snug tracking-tight", className)} {...props} />;
}

export function AlertDescription({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("text-xs leading-relaxed opacity-95 min-w-0", className)} {...props} />;
}
