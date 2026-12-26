import * as React from "react"
import { BarChart3, BookOpen, LayoutDashboard, Shield, Terminal } from "lucide-react"

import { NavMain, type NavMainItem } from "@/components/nav-main"
import { NavUser } from "@/components/nav-user"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar"
import { cn } from "@/lib/utils"
import type { NavSection, ZaloAccountInfo } from "@/types/zkc"

export interface AppSidebarProps extends React.ComponentProps<typeof Sidebar> {
  isDarwin: boolean
  activeSection: NavSection
  onSelectSection: (section: NavSection) => void
  accountCount: number
  logCount: number
  hasAnalyzed: boolean
  primaryAccount: ZaloAccountInfo | null
}

export function AppSidebar({
  isDarwin,
  activeSection,
  onSelectSection,
  accountCount,
  logCount,
  hasAnalyzed,
  primaryAccount,
  ...props
}: AppSidebarProps) {
  const { isMobile, setOpenMobile } = useSidebar()

  const navItems: NavMainItem[] = React.useMemo(
    () => [
      {
        id: "overview",
        title: "Tổng quan & Tài khoản",
        icon: LayoutDashboard,
        badge: accountCount > 0 ? String(accountCount) : null,
      },
      {
        id: "analyzer",
        title: "Phân tích dữ liệu",
        icon: BarChart3,
        badge: hasAnalyzed ? "OK" : null,
      },
      {
        id: "guide",
        title: "Hướng dẫn",
        icon: BookOpen,
      },
      {
        id: "logs",
        title: "Nhật ký",
        icon: Terminal,
        badge: logCount > 0 ? String(logCount) : null,
      },
    ],
    [accountCount, hasAnalyzed, logCount]
  )

  return (
    <Sidebar collapsible="icon" variant="inset" {...props}>
      <SidebarHeader className={cn(isDarwin ? "pt-0" : undefined)}>
        {isDarwin ? (
          <div className="app-drag h-10 shrink-0" aria-hidden="true" />
        ) : null}
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              size="lg"
              tooltip="Zalo Key Capture"
              onClick={() => {
                onSelectSection("overview")
                if (isMobile) setOpenMobile(false)
              }}
              className="app-no-drag cursor-pointer data-[slot=sidebar-menu-button]:p-1.5!"
            >
              <div className="flex aspect-square size-8 shrink-0 items-center justify-center rounded-lg border border-sidebar-border/80 bg-surface text-sidebar-foreground">
                <Shield className="size-4" />
              </div>
              <div className="grid flex-1 text-left text-xs leading-tight min-w-0">
                <span className="truncate text-[13px] font-semibold tracking-[-0.015em]">
                  Zalo Key Capture
                </span>
                <span className="truncate text-[11px] text-muted-foreground">
                  Backup &amp; Phân tích
                </span>
              </div>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>

      <SidebarContent>
        <NavMain
          items={navItems}
          activeSection={activeSection}
          onSelectSection={onSelectSection}
        />
      </SidebarContent>

      <SidebarFooter>
        <NavUser
          account={primaryAccount}
          accountCount={accountCount}
          onSelectSection={onSelectSection}
        />
      </SidebarFooter>

      <SidebarRail />
    </Sidebar>
  )
}
