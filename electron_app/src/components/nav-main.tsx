import type { LucideIcon } from "lucide-react"

import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { cn } from "@/lib/utils"
import type { NavSection } from "@/types/zkc"

export interface NavMainItem {
  id: NavSection
  title: string
  icon: LucideIcon
  badge?: string | null
}

export function NavMain({
  items,
  activeSection,
  onSelectSection,
}: {
  items: NavMainItem[]
  activeSection: NavSection
  onSelectSection: (section: NavSection) => void
}) {
  const { isMobile, setOpenMobile } = useSidebar()

  const handleSelect = (id: NavSection) => {
    onSelectSection(id)
    if (isMobile) {
      setOpenMobile(false)
    }
  }

  return (
    <SidebarGroup>
      <SidebarGroupContent>
        <SidebarMenu className="gap-1">
          {items.map((item) => {
            const active = activeSection === item.id
            const Icon = item.icon
            return (
              <SidebarMenuItem key={item.id}>
                <SidebarMenuButton
                  tooltip={item.title}
                  isActive={active}
                  onClick={() => handleSelect(item.id)}
                  className={cn(
                    "app-no-drag h-9 rounded-lg px-2.5 text-[13px] cursor-pointer transition-colors",
                    item.badge ? "pr-9" : undefined,
                    active
                      ? "bg-sidebar-accent text-sidebar-accent-foreground font-medium"
                      : "text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-foreground"
                  )}
                >
                  <Icon className="size-4 shrink-0" />
                  <span>{item.title}</span>
                </SidebarMenuButton>
                {item.badge ? (
                  <SidebarMenuBadge
                    className={cn(
                      "top-2 font-mono text-[10px] tabular-nums",
                      active ? "text-sidebar-foreground" : "text-muted-foreground"
                    )}
                  >
                    {item.badge}
                  </SidebarMenuBadge>
                ) : null}
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}
