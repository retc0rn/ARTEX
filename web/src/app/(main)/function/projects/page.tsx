"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { ArchiveIcon, BriefcaseIcon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, ExecProfile, ProjectWithStats } from "@/lib/types";
import { ASSESSMENT_TYPES, ASSESSMENT_TYPE_LABELS } from "@/lib/types";
import { useProjectStore } from "@/stores/project/project-store";

// WS4 §5.4: engagement projects. A project groups the tasks of one
// engagement, owns the scope default (company) and the default execution
// profile, and nests task workspaces under
// data/projects/<client-slug>/<slug>/. Archiving hides a finished engagement
// from the switcher default; delete refuses while tasks reference the project
// unless detaching them first.

interface ProjectForm {
  id: number | null; // null = creating
  name: string;
  companyId: string; // "" = no client
  description: string;
  defaultExecProfileId: string; // "" = no default
  artifactRoot: string;
}

const emptyProjectForm: ProjectForm = {
  id: null,
  name: "",
  companyId: "",
  description: "",
  defaultExecProfileId: "",
  artifactRoot: "",
};

export default function ProjectsPage() {
  const router = useRouter();
  const setProject = useProjectStore((s) => s.setProject);
  const [projects, setProjects] = React.useState<ProjectWithStats[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [execProfiles, setExecProfiles] = React.useState<ExecProfile[]>([]);
  const [editor, setEditor] = React.useState<ProjectForm | null>(null);
  // WS4 §5.4 bugfix: the sheet's open state is decoupled from the editor
  // form. Opening sets both; closing only flips sheetOpen and keeps the form
  // mounted so the close animation never re-renders with editor === null
  // (which previously left a ghost "Edit project" sheet stuck open after
  // create/save).
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [p, c, e] = await Promise.all([api.projects(), api.companies(), api.execProfiles()]);
      setProjects(p);
      setCompanies(c);
      setExecProfiles(e);
    } catch (err) {
      toast.error(t("Failed to load projects: {error}", { error: (err as Error).message }));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const openEdit = (p: ProjectWithStats) => {
    setEditor({
      id: p.id,
      name: p.name,
      companyId: p.company_id ? String(p.company_id) : "",
      description: p.description ?? "",
      defaultExecProfileId: p.default_exec_profile_id ? String(p.default_exec_profile_id) : "",
      artifactRoot: p.artifact_root ?? "",
    });
    setSheetOpen(true);
  };

  const save = async () => {
    if (!editor) return;
    setSaving(true);
    try {
      const input = {
        name: editor.name.trim(),
        company_id: editor.companyId ? Number(editor.companyId) : null,
        clear_company: editor.companyId === "",
        description: editor.description,
        default_exec_profile_id: editor.defaultExecProfileId ? Number(editor.defaultExecProfileId) : null,
        clear_exec_profile: editor.defaultExecProfileId === "",
        artifact_root: editor.artifactRoot,
      };
      if (editor.id === null) {
        await api.createProject(input);
        toast.success(t("Project created"));
      } else {
        await api.updateProject(editor.id, input);
        toast.success(t("Project updated"));
      }
      setSheetOpen(false);
      await load();
    } catch (err) {
      toast.error(t("Failed to save project: {error}", { error: (err as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const setArchived = async (p: ProjectWithStats, archived: boolean) => {
    try {
      await api.updateProject(p.id, { status: archived ? "archived" : "active" });
      toast.success(archived ? t("Project archived") : t("Project reactivated"));
      await load();
    } catch (err) {
      toast.error(t("Failed to update project: {error}", { error: (err as Error).message }));
    }
  };

  const remove = async (p: ProjectWithStats) => {
    const detach =
      p.task_count > 0 &&
      window.confirm(
        t("{count} tasks reference this project. Detach them (their workspaces move back to the flat layout) and delete?", {
          count: p.task_count,
        }),
      );
    if (p.task_count > 0 && !detach) return;
    if (p.task_count === 0 && !window.confirm(t("Delete project {name}?", { name: p.name }))) return;
    try {
      await api.deleteProject(p.id, detach);
      toast.success(t("Project deleted"));
      await load();
    } catch (err) {
      toast.error(t("Failed to delete project: {error}", { error: (err as Error).message }));
    }
  };

  const openTasks = (p: ProjectWithStats) => {
    setProject(p.id, p.name);
    router.push("/function/tasks");
  };

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-semibold text-lg">{t("Projects")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("One engagement per project: scope defaults, execution-profile default, and segregated workspaces.")}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RefreshCwIcon className="size-4" />
            {t("Refresh")}
          </Button>
          <Button
            size="sm"
            onClick={() => {
              setEditor(emptyProjectForm);
              setSheetOpen(true);
            }}
          >
            <PlusIcon className="size-4" />
            {t("New project")}
          </Button>
        </div>
      </div>

      {projects.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-muted-foreground text-sm">
            {t("No projects yet. Create one to group an engagement's tasks and keep its data segregated.")}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {projects.map((p) => (
            <Card key={p.id}>
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="flex items-center gap-2 text-base">
                    <BriefcaseIcon className="size-4 shrink-0" />
                    <span className="truncate">{p.name}</span>
                  </CardTitle>
                  <Badge variant={p.status === "active" ? "default" : "secondary"}>{p.status}</Badge>
                </div>
                <CardDescription className="truncate">
                  {p.company_name || t("No client")} · {p.slug}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {p.description ? <p className="line-clamp-2 text-muted-foreground text-sm">{p.description}</p> : null}
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
                  <span>{t("{count} tasks", { count: p.task_count })}</span>
                  {Object.entries(p.findings_by_severity ?? {}).map(([sev, n]) => (
                    <span key={sev} className="text-muted-foreground">
                      {sev || "unrated"}: {n}
                    </span>
                  ))}
                </div>
                <p className="truncate text-muted-foreground text-xs" title={p.workspace_dir}>
                  data/{p.workspace_dir}
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" size="sm" onClick={() => openTasks(p)}>
                    {t("Open tasks")}
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => openEdit(p)}>
                    <PencilIcon className="size-4" />
                    {t("Edit")}
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => void setArchived(p, p.status === "active")}>
                    <ArchiveIcon className="size-4" />
                    {p.status === "active" ? t("Archive") : t("Reactivate")}
                  </Button>
                  <Button variant="outline" size="sm" onClick={() => void remove(p)}>
                    <Trash2Icon className="size-4" />
                    {t("Delete")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-md">
          <SheetHeader>
            <SheetTitle>{editor == null || editor.id === null ? t("New project") : t("Edit project")}</SheetTitle>
            <SheetDescription>
              {t("The workspace path (projects/<client>/<slug>) is fixed at creation; renaming never moves data.")}
            </SheetDescription>
          </SheetHeader>
          {editor ? (
            <div className="flex flex-col gap-4 p-4">
              <div className="grid gap-2">
                <Label htmlFor="proj-name">{t("Name")}</Label>
                <Input
                  id="proj-name"
                  value={editor.name}
                  onChange={(e) => setEditor({ ...editor, name: e.target.value })}
                  placeholder={t("Acme Q1 external")}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="proj-company">{t("Client (company)")}</Label>
                <NativeSelect
                  id="proj-company"
                  value={editor.companyId}
                  onChange={(e) => setEditor({ ...editor, companyId: e.target.value })}
                >
                  <NativeSelectOption value="">{t("No client")}</NativeSelectOption>
                  {companies.map((c) => (
                    <NativeSelectOption key={c.id} value={String(c.id)}>
                      {c.name}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="proj-desc">{t("Description")}</Label>
                <Textarea
                  id="proj-desc"
                  value={editor.description}
                  onChange={(e) => setEditor({ ...editor, description: e.target.value })}
                  rows={3}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="proj-exec">{t("Default execution profile")}</Label>
                <NativeSelect
                  id="proj-exec"
                  value={editor.defaultExecProfileId}
                  onChange={(e) => setEditor({ ...editor, defaultExecProfileId: e.target.value })}
                >
                  <NativeSelectOption value="">{t("None (local runner)")}</NativeSelectOption>
                  {execProfiles.map((e) => (
                    <NativeSelectOption key={e.id} value={String(e.id)}>
                      {e.name}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <p className="text-muted-foreground text-xs">
                  {t("New tasks in this project inherit it; per-task and per-intent routing still win.")}
                </p>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="proj-artifacts">{t("Artifact root (optional)")}</Label>
                <Input
                  id="proj-artifacts"
                  value={editor.artifactRoot}
                  onChange={(e) => setEditor({ ...editor, artifactRoot: e.target.value })}
                  placeholder={t("<workspace>/exports")}
                />
              </div>
              {editor.id !== null ? (
                <TypeProfilesEditor projectId={editor.id} execProfiles={execProfiles} />
              ) : (
                <p className="text-muted-foreground text-xs">
                  {t("Per-assessment-type execution profiles can be bound after the project is created.")}
                </p>
              )}
              <Button disabled={saving || editor.name.trim() === ""} onClick={() => void save()}>
                {saving ? t("Saving…") : editor.id === null ? t("Create project") : t("Save changes")}
              </Button>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

// TypeProfilesEditor binds execution profiles per assessment type on one
// project (WS5 §6.2). Task creation resolves explicit pick → this map → the
// project's flat default → none. Each row saves immediately; "None" removes
// the binding.
function TypeProfilesEditor({ projectId, execProfiles }: { projectId: number; execProfiles: ExecProfile[] }) {
  const [profiles, setProfiles] = React.useState<Record<string, number> | null>(null);
  const [busyType, setBusyType] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    api
      .projectTypeProfiles(projectId)
      .then((m) => {
        if (alive) setProfiles(m);
      })
      .catch((err) => {
        if (alive) toast.error(t("Failed to load type profiles: {error}", { error: (err as Error).message }));
      });
    return () => {
      alive = false;
    };
  }, [projectId]);

  async function change(assessmentType: string, raw: string) {
    setBusyType(assessmentType);
    try {
      setProfiles(await api.setProjectTypeProfile(projectId, assessmentType, raw === "" ? 0 : Number(raw)));
    } catch (err) {
      toast.error(t("Failed to save type profile: {error}", { error: (err as Error).message }));
    } finally {
      setBusyType("");
    }
  }

  return (
    <div className="grid gap-2">
      <Label>{t("Execution profile per assessment type")}</Label>
      <div className="flex flex-col gap-1.5 rounded-md border p-2.5">
        {ASSESSMENT_TYPES.map((at) => (
          <div key={at} className="flex items-center gap-2">
            <span className="w-32 shrink-0 text-sm">{t(ASSESSMENT_TYPE_LABELS[at])}</span>
            <NativeSelect
              size="sm"
              className="flex-1"
              value={profiles?.[at] ? String(profiles[at]) : ""}
              disabled={profiles === null || busyType === at}
              onChange={(e) => void change(at, e.target.value)}
            >
              <NativeSelectOption value="">{t("None (project default)")}</NativeSelectOption>
              {execProfiles.map((e) => (
                <NativeSelectOption key={e.id} value={String(e.id)}>
                  {e.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
        ))}
      </div>
      <p className="text-muted-foreground text-xs">
        {t(
          "New tasks of each type bind to the profile chosen here; without a row they fall back to the project's default execution profile.",
        )}
      </p>
    </div>
  );
}
