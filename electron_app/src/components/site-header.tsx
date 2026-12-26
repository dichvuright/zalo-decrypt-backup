import { Moon, RefreshCw, Sun } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { SidebarTrigger, useSidebar } from "@/components/ui/sidebar"
import { cn } from "@/lib/utils"
import type { NavSection } from "@/types/zkc"

export type ThemeMode = "dark" | "light"

export interface SiteHeaderProps {
  isDarwin: boolean
  activeSection: NavSection
  theme: ThemeMode
  onToggleTheme: () => void
  scanning: boolean
  onScanMachine: () => void
  statusLabel: string
  statusColor: "neutral" | "success" | "warning" | "destructive"
}

const SECTION_TITLES: Record<NavSection, string> = {
  overview: "Tổng quan & Tài khoản",
  analyzer: "Phân tích dữ liệu",
  guide: "Hướng dẫn sử dụng",
  logs: "Nhật ký hoạt động",
}

const DOT_CLASS: Record<SiteHeaderProps["statusColor"], string> = {
  neutral: "bg-muted-foreground",
  success: "bg-[var(--success-fg)]",
  warning: "bg-[var(--warning-fg)]",
  destructive: "bg-[var(--destructive-fg)]",
}

export function SiteHeader({
  isDarwin,
  activeSection,
  theme,
  onToggleTheme,
  scanning,
  onScanMachine,
  statusLabel,
  statusColor,
}: SiteHeaderProps) {
  const { isMobile, state } = useSidebar()
  const isLight = theme === "light"

  // On macOS hiddenInset, keep left padding clear of traffic lights (x: 16..70px)
  // when mobile Sheet hides the sidebar or desktop sidebar is collapsed to 48px icon strip.
  const darwinLeftPad = isDarwin
    ? isMobile
      ? "pl-[82px]"
      : state === "collapsed"
        ? "pl-7"
        : "pl-4"
    : "pl-3 sm:pl-4"

  return (
    <header className="app-drag sticky top-0 z-20 flex h-(--header-height) shrink-0 items-center gap-2 border-b border-border/70 bg-background/95 md:rounded-t-xl transition-[width,height] ease-linear">
      <div
        className={cn(
          "flex w-full items-center gap-1.5 pr-3 sm:pr-4 lg:gap-2 lg:pr-5 min-w-0",
          darwinLeftPad
        )}
      >
        <SidebarTrigger className="app-no-drag -ml-1 shrink-0 size-8" />
        <Separator
          orientation="vertical"
          className="mx-1 data-[orientation=vertical]:h-4 shrink-0 bg-border/70"
        />
        <h1 className="truncate text-[14px] sm:text-[15px] font-semibold tracking-[-0.015em] text-foreground min-w-0">
          {SECTION_TITLES[activeSection]}
        </h1>

        <div className="app-no-drag ml-auto flex items-center gap-1.5 sm:gap-2 shrink-0">
          <div
            role="status"
            aria-live="polite"
            className="inline-flex h-7 items-center gap-1.5 rounded-full border border-border/70 bg-surface/80 px-2 sm:px-2.5 text-[11px] font-medium text-foreground max-w-28 sm:max-w-none"
            title={statusLabel}
          >
            <span
              className={cn("size-1.5 rounded-full shrink-0", DOT_CLASS[statusColor])}
              aria-hidden="true"
            />
            <span className="truncate">{statusLabel}</span>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onToggleTheme}
            aria-pressed={isLight}
            aria-label={isLight ? "Chuyển sang giao diện tối" : "Chuyển sang giao diện sáng"}
            className="h-8 px-2.5 border-border/70"
          >
            {isLight ? (
              <>
                <Moon className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Tối</span>
              </>
            ) : (
              <>
                <Sun className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Sáng</span>
              </>
            )}
          </Button>

          <Button
            type="button"
            variant="default"
            size="sm"
            onClick={onScanMachine}
            disabled={scanning}
            className="h-8 px-2.5 sm:px-3"
          >
            <RefreshCw
              className={scanning ? "size-3.5 animate-spin" : "size-3.5"}
              aria-hidden="true"
            />
            <span className="hidden min-[440px]:inline">
              {scanning ? "Đang quét..." : "Quét máy"}
            </span>
          </Button>
        </div>
      </div>
    </header>
  )
}
