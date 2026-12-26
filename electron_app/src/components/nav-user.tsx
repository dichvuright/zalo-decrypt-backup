import {
  BarChart3,
  Check,
  ChevronsUpDown,
  Copy,
  LayoutDashboard,
} from "lucide-react"
import * as React from "react"

import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { copyToClipboard } from "@/lib/utils"
import type { NavSection, ZaloAccountInfo } from "@/types/zkc"

function getInitials(name?: string | null): string {
  const clean = (name || "").trim()
  if (!clean) return "ZL"
  const parts = clean.split(/\s+/).filter(Boolean)
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase()
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
}

export function NavUser({
  account,
  accountCount,
  onSelectSection,
}: {
  account: ZaloAccountInfo | null
  accountCount: number
  onSelectSection: (section: NavSection) => void
}) {
  const { isMobile, setOpenMobile } = useSidebar()
  const [copied, setCopied] = React.useState(false)

  const title = account
    ? account.displayName || (account.uid ? `UID ${account.uid}` : account.appName || "Zalo")
    : "Chưa phát hiện tài khoản"

  const subtitle = account
    ? [
        account.uid ? `UID ${account.uid}` : "Chưa đăng nhập",
        account.version ? `v${account.version}` : null,
      ]
        .filter(Boolean)
        .join(" · ")
    : "Bấm Quét máy ở góc trên"

  const handleCopyUid = async () => {
    if (!account?.uid) return
    const ok = await copyToClipboard(account.uid)
    if (ok) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              className="app-no-drag cursor-pointer rounded-lg data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <Avatar className="h-8 w-8 rounded-lg border border-sidebar-border/80">
                <AvatarFallback className="rounded-lg bg-surface text-foreground text-[11px] font-semibold font-mono">
                  {account ? getInitials(account.displayName || account.appName) : "ZL"}
                </AvatarFallback>
              </Avatar>
              <div className="grid flex-1 text-left text-xs leading-tight min-w-0">
                <span className="truncate font-medium text-sidebar-foreground">{title}</span>
                <span className="truncate font-mono text-[11px] tabular-nums text-muted-foreground">
                  {subtitle}
                </span>
              </div>
              <ChevronsUpDown className="ml-auto size-4 shrink-0 text-muted-foreground" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            className="w-(--radix-dropdown-menu-trigger-width) min-w-56 rounded-lg"
            side={isMobile ? "bottom" : "right"}
            align="end"
            sideOffset={4}
          >
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-center gap-2 px-1.5 py-1.5 text-left text-xs">
                <Avatar className="h-8 w-8 rounded-lg border border-border/70">
                  <AvatarFallback className="rounded-lg bg-surface text-foreground text-[11px] font-semibold font-mono">
                    {account ? getInitials(account.displayName || account.appName) : "ZL"}
                  </AvatarFallback>
                </Avatar>
                <div className="grid flex-1 text-left text-xs leading-tight min-w-0">
                  <span className="truncate font-medium text-foreground">{title}</span>
                  <span className="truncate font-mono text-[11px] tabular-nums text-muted-foreground">
                    {subtitle}
                  </span>
                </div>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              {account?.uid ? (
                <DropdownMenuItem onClick={() => void handleCopyUid()}>
                  {copied ? <Check /> : <Copy />}
                  <span>{copied ? "Đã sao chép UID" : "Sao chép UID"}</span>
                </DropdownMenuItem>
              ) : null}
              <DropdownMenuItem
                onClick={() => {
                  onSelectSection("overview")
                  if (isMobile) setOpenMobile(false)
                }}
              >
                <LayoutDashboard />
                <span>Tổng quan ({accountCount} tài khoản)</span>
              </DropdownMenuItem>
              <DropdownMenuItem
                onClick={() => {
                  onSelectSection("analyzer")
                  if (isMobile) setOpenMobile(false)
                }}
              >
                <BarChart3 />
                <span>Phân tích dữ liệu</span>
              </DropdownMenuItem>
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
