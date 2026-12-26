import * as React from "react"
import { cn } from "@/lib/utils"

export type NativeSelectProps = React.SelectHTMLAttributes<HTMLSelectElement>

export const NativeSelect = React.forwardRef<HTMLSelectElement, NativeSelectProps>(
  ({ className, children, ...props }, ref) => {
    return (
      <select
        ref={ref}
        className={cn(
          "flex h-9 w-full min-w-0 rounded-md border border-[var(--border-strong)] bg-background px-2.5 py-1.5 text-xs sm:text-sm text-foreground transition-colors cursor-pointer",
          "focus-visible:outline-2 focus-visible:outline-foreground focus-visible:outline-offset-0 focus-visible:border-foreground",
          "disabled:cursor-not-allowed disabled:opacity-50",
          className
        )}
        {...props}
      >
        {children}
      </select>
    )
  }
)
NativeSelect.displayName = "NativeSelect"
