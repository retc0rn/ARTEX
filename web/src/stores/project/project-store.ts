"use client";

import { create } from "zustand";
import { persist } from "zustand/middleware";

// The sidebar's project switcher (WS4); null means "all projects". The tasks
// page passes the id to the server as the `project` query value; "none"
// selects the unassigned tasks.
type ProjectState = {
  projectId: number | null;
  projectName: string;
  setProject: (id: number | null, name?: string) => void;
};

export const useProjectStore = create<ProjectState>()(
  persist(
    (set) => ({
      projectId: null,
      projectName: "",
      setProject: (id, name = "") => set({ projectId: id, projectName: id === null ? "" : name }),
    }),
    { name: "artex-active-project" },
  ),
);

// useActiveProject returns the active project id as the `project` query value,
// or undefined when every project is in view.
export function useActiveProject(): string | undefined {
  const projectId = useProjectStore((s) => s.projectId);
  return projectId === null ? undefined : String(projectId);
}

// useActiveProjectID is the numeric id, for filters and creation defaults.
export function useActiveProjectID(): number | null {
  return useProjectStore((s) => s.projectId);
}
