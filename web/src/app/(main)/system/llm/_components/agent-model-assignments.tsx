"use client";

import * as React from "react";

import { Loader2Icon, RotateCcwIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Agent, LLMProfile } from "@/lib/types";

const INHERIT = "__inherit__";
const PLANNING_KEYS = ["goals", "planner", "mainagent", "reviewer"];
const EXECUTION_KEYS = ["worker"];

type Assignments = Record<string, string>;

function selectionOf(agent: Agent): string {
  return agent.llm_profile_id == null ? INHERIT : String(agent.llm_profile_id);
}

function assignmentsOf(agents: Agent[]): Assignments {
  return Object.fromEntries(agents.map((agent) => [agent.key, selectionOf(agent)]));
}

export function AgentModelAssignments({ profiles }: { profiles: LLMProfile[] }) {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [saved, setSaved] = React.useState<Assignments>({});
  const [current, setCurrent] = React.useState<Assignments>({});
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const rows = await api.agents();
      const assignments = assignmentsOf(rows);
      setAgents(rows);
      setSaved(assignments);
      setCurrent(assignments);
    } catch (error) {
      toast.error(t("Failed to load agent model assignments: {error}", { error: (error as Error).message }));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const groups = React.useMemo(() => {
    const byKey = new Map(agents.map((agent) => [agent.key, agent]));
    const take = (keys: string[]) =>
      keys.flatMap((key) => {
        const agent = byKey.get(key);
        return agent ? [agent] : [];
      });
    const core = new Set([...PLANNING_KEYS, ...EXECUTION_KEYS]);
    return [
      {
        id: "planning",
        title: t("Planning & orchestration"),
        description: t(
          "Goal decomposition, task planning, human coordination, and independent review. These roles often benefit most from a stronger model.",
        ),
        agents: take(PLANNING_KEYS),
        bulk: true,
      },
      {
        id: "execution",
        title: t("Testing & execution"),
        description: t(
          "Workers execute testing intents and usually account for most model calls, making them a good place to control cost.",
        ),
        agents: take(EXECUTION_KEYS),
        bulk: false,
      },
      {
        id: "other",
        title: t("Standalone & custom agents"),
        description: t(
          "Chat, solo pentest, platform operations, and custom agents use these assignments when no conversation override is set.",
        ),
        agents: agents.filter((agent) => !core.has(agent.key)),
        bulk: false,
      },
    ].filter((group) => group.agents.length > 0);
  }, [agents]);

  const dirtyKeys = agents.filter((agent) => current[agent.key] !== saved[agent.key]).map((agent) => agent.key);

  function assign(keys: string[], value: string) {
    setCurrent((previous) => {
      const next = { ...previous };
      for (const key of keys) next[key] = value;
      return next;
    });
  }

  async function save() {
    if (saving || dirtyKeys.length === 0) return;
    setSaving(true);
    try {
      // Keep writes sequential: each binding update also refreshes live agent
      // runtimes, so parallel saves would needlessly rebuild them concurrently.
      for (const key of dirtyKeys) {
        const value = current[key];
        await api.saveAgentConfig(key, { llm_profile_id: value === INHERIT ? null : Number(value) });
      }
      setSaved(current);
      toast.success(t("Saved model assignments for {count} agent(s)", { count: dirtyKeys.length }));
    } catch (error) {
      // Some earlier writes may have succeeded. Reload instead of leaving the
      // form claiming that every displayed value is the persisted value.
      await load();
      toast.error(
        t("Model assignment save failed; persisted settings were reloaded. {error}", {
          error: (error as Error).message,
        }),
      );
    } finally {
      setSaving(false);
    }
  }

  function profileOptions() {
    return (
      <>
        <SelectItem value={INHERIT}>{t("Inherit task / global model")}</SelectItem>
        {profiles.map((profile) => (
          <SelectItem key={profile.id} value={profile.id}>
            {profile.name} · {profile.model}
            {profile.is_default ? ` · ${t("active")}` : ""}
          </SelectItem>
        ))}
      </>
    );
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl">
          <h2 className="font-medium">{t("Agent model assignments")}</h2>
          <p className="mt-1 text-muted-foreground text-sm leading-relaxed">
            {t(
              "Assign a stronger profile to planning roles and a lower-cost profile to workers without editing each agent separately. An explicit agent assignment takes priority over the task model chain; inherited roles follow the task chain, then the globally active profile.",
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {dirtyKeys.length > 0 && (
            <Badge variant="secondary">{t("{count} unsaved", { count: dirtyKeys.length })}</Badge>
          )}
          <Button
            variant="outline"
            size="sm"
            disabled={saving || dirtyKeys.length === 0}
            onClick={() => setCurrent(saved)}
          >
            <RotateCcwIcon /> {t("Reset")}
          </Button>
          <Button size="sm" disabled={saving || loading || dirtyKeys.length === 0} onClick={() => void save()}>
            {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
            {saving ? t("Saving…") : t("Save assignments")}
          </Button>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center justify-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
          <Loader2Icon className="size-4 animate-spin" /> {t("Loading agent assignments…")}
        </div>
      ) : (
        groups.map((group) => (
          <Card key={group.id} className="gap-0 py-0">
            <CardHeader className="gap-1 border-b px-4 py-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <CardTitle className="text-sm">{group.title}</CardTitle>
                  <CardDescription className="mt-1 max-w-3xl leading-relaxed">{group.description}</CardDescription>
                </div>
                {group.bulk && (
                  <Select
                    value=""
                    onValueChange={(value) =>
                      assign(
                        group.agents.map((agent) => agent.key),
                        value,
                      )
                    }
                  >
                    <SelectTrigger className="w-full sm:w-72" aria-label={t("Set all planning role models")}>
                      <SelectValue placeholder={t("Set all planning roles…")} />
                    </SelectTrigger>
                    <SelectContent>{profileOptions()}</SelectContent>
                  </Select>
                )}
              </div>
            </CardHeader>
            <CardContent className="px-4 py-0">
              {group.agents.map((agent, index) => {
                const selected = current[agent.key] ?? INHERIT;
                return (
                  <div
                    key={agent.key}
                    className={`grid items-center gap-3 py-4 lg:grid-cols-[minmax(0,1fr)_minmax(280px,400px)] ${index > 0 ? "border-t" : ""}`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{agent.name}</span>
                        <code className="text-muted-foreground text-xs">{agent.key}</code>
                        {selected === INHERIT && <Badge variant="outline">{t("Inherited")}</Badge>}
                      </div>
                      <p className="mt-1 line-clamp-2 text-muted-foreground text-xs leading-relaxed">
                        {agent.description || t("Custom agent")}
                      </p>
                    </div>
                    <Select value={selected} onValueChange={(value) => assign([agent.key], value)}>
                      <SelectTrigger className="w-full" aria-label={t("Model for {name}", { name: agent.name })}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>{profileOptions()}</SelectContent>
                    </Select>
                  </div>
                );
              })}
            </CardContent>
          </Card>
        ))
      )}

      <p className="text-muted-foreground text-xs leading-relaxed">
        {t(
          "Priority: agent assignment → task or conversation model → globally active profile. Changes apply to subsequent agent runs and model calls; they do not interrupt a model call already in flight.",
        )}
      </p>
    </div>
  );
}
