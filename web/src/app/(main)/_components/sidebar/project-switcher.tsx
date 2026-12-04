"use client";

import * as React from "react";

import Link from "next/link";

import { BriefcaseIcon, CheckIcon, ChevronsUpDown, LayersIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ProjectWithStats } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useProjectStore } from "@/stores/project/project-store";

// The active project narrows the task surfaces to one engagement (WS4).
// "All projects" is the default and the way back out; it is never persisted as
// a sentinel, the store holds null for it. Archived projects stay selectable
// so their finished engagements remain browsable.
export function ProjectSwitcher() {
  const { isMobile, setOpenMobile } = useSidebar();
  const projectId = useProjectStore((s) => s.projectId);
  const projectName = useProjectStore((s) => s.projectName);
  const setProject = useProjectStore((s) => s.setProject);

  const [open, setOpen] = React.useState(false);
  const [projects, setProjects] = React.useState<ProjectWithStats[]>([]);
  const [error, setError] = React.useState<string | null>(null);

  // Loaded on mount for the trigger label, and again on open and after a
  // switch so a project created on the projects page shows up without a
  // reload. open and projectId are triggers here, hence the voids.
  React.useEffect(() => {
    void open;
    void projectId;
    let disposed = false;
    api
      .projects()
      .then((rows) => {
        if (disposed) return;
        setProjects(rows);
        setError(null);
      })
      .catch((e) => {
        if (disposed) return;
        setError(String((e as Error)?.message ?? e));
      });
    return () => {
      disposed = true;
    };
  }, [open, projectId]);

  const active = projectId === null ? null : (projects.find((p) => p.id === projectId) ?? null);

  const select = (id: number | null, name = "") => {
    setProject(id, name);
    setOpen(false);
    if (isMobile) setOpenMobile(false);
  };

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <Popover open={open} onOpenChange={setOpen}>
          <PopoverTrigger asChild>
            <SidebarMenuButton
              size="lg"
              aria-label={t("Switch project")}
              className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <div className="flex size-8 shrink-0 items-center justify-center rounded-md bg-sidebar-accent">
                {active ? <BriefcaseIcon className="size-4" /> : <LayersIcon className="size-4" />}
              </div>
              <div className="grid flex-1 text-left leading-tight">
                <span className="truncate font-medium text-sm">{projectName || t("All projects")}</span>
                <span className="truncate text-muted-foreground text-xs">
                  {projectId === null
                    ? t("Every engagement in view")
                    : active
                      ? t("{count} tasks", { count: active.task_count })
                      : t("Project")}
                </span>
              </div>
              <ChevronsUpDown className="ml-auto size-4 shrink-0 opacity-60" />
            </SidebarMenuButton>
          </PopoverTrigger>
          <PopoverContent className="w-64 p-0" align="start">
            <Command>
              <CommandInput placeholder={t("Search project…")} />
              <CommandList>
                <CommandEmpty>{error ? t("Failed to load projects") : t("No project found")}</CommandEmpty>
                <CommandGroup>
                  <CommandItem value="__all__ all projects" onSelect={() => select(null)}>
                    <LayersIcon className="size-4" />
                    <span className="flex-1 truncate">{t("All projects")}</span>
                    <CheckIcon className={cn("size-4", projectId === null ? "opacity-100" : "opacity-0")} />
                  </CommandItem>
                </CommandGroup>
                {projects.length > 0 ? (
                  <>
                    <CommandSeparator />
                    <CommandGroup heading={t("Projects")}>
                      {projects.map((project) => (
                        <CommandItem
                          key={project.id}
                          value={`${project.name} ${project.id}`}
                          onSelect={() => select(project.id, project.name)}
                        >
                          <BriefcaseIcon className="size-4 shrink-0" />
                          <span className="flex-1 truncate">
                            {project.name}
                            {project.status === "archived" ? ` (${t("archived")})` : ""}
                          </span>
                          <span className="text-muted-foreground text-xs tabular-nums">{project.task_count}</span>
                          <CheckIcon className={cn("size-4", projectId === project.id ? "opacity-100" : "opacity-0")} />
                        </CommandItem>
                      ))}
                    </CommandGroup>
                  </>
                ) : null}
              </CommandList>
            </Command>
            <div className="border-t p-2">
              <Button variant="ghost" size="sm" className="w-full justify-start" asChild>
                <Link prefetch={false} href="/function/projects">
                  {t("Manage projects")}
                </Link>
              </Button>
            </div>
          </PopoverContent>
        </Popover>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
