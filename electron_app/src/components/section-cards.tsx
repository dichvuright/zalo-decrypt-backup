import type * as React from "react"

import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardAction,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { cn } from "@/lib/utils"

export interface KpiCardItem {
  id: string
  label: string
  value: string
  badge?: string | null
  badgeVariant?: "default" | "secondary" | "destructive" | "success" | "warning" | "outline"
  footerTitle?: string
  footerSub?: string
  icon?: React.ReactNode
}

export function SectionCards({
  items,
  className,
}: {
  items: KpiCardItem[]
  className?: string
}) {
  return (
    <div
      className={cn(
        "grid grid-cols-1 gap-2.5 @[440px]/main:grid-cols-2 @[760px]/main:grid-cols-4",
        className
      )}
    >
      {items.map((item) => (
        <Card key={item.id} className="@container/card py-3.5 gap-2.5 bg-surface/80 border-border/70">
          <CardHeader className="px-4">
            <CardDescription className="flex items-center gap-1.5 text-[11px]">
              {item.icon}
              <span className="truncate">{item.label}</span>
            </CardDescription>
            <CardTitle className="text-base sm:text-lg font-semibold tabular-nums truncate">
              {item.value}
            </CardTitle>
            {item.badge ? (
              <CardAction>
                <Badge variant={item.badgeVariant ?? "secondary"}>{item.badge}</Badge>
              </CardAction>
            ) : null}
          </CardHeader>
          {item.footerTitle || item.footerSub ? (
            <CardFooter className="flex-col items-start gap-0.5 px-4 text-[11px]">
              {item.footerTitle ? (
                <div className="line-clamp-1 font-medium text-foreground">{item.footerTitle}</div>
              ) : null}
              {item.footerSub ? (
                <div className="text-muted-foreground line-clamp-1">{item.footerSub}</div>
              ) : null}
            </CardFooter>
          ) : null}
        </Card>
      ))}
    </div>
  )
}
