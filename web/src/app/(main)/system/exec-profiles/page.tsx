"use client";

import * as React from "react";

import { PlayIcon, PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ExecProfile, ExecRouteRule } from "@/lib/types";

// WS3 §4.7: execution-profile management. Profiles are named SSH execution
// targets (external Kali VM, GPU hashcat box, per-client internal VMs) that
// tasks and argv rules route agent shell commands to. Secrets are write-only:
// the form sends them, the API never returns them.

interface ProfileForm {
  id: number | null; // null = creating
  name: string;
  host: string;
  port: string;
  username: string;
  authKind: string;
  sshKey: string;
  sshPassword: string;
  remoteRoot: string;
  upstreamProxy: string;
  concurrency: string;
}

const emptyProfileForm: ProfileForm = {
  id: null,
  name: "",
  host: "",
  port: "22",
  username: "",
  authKind: "key",
  sshKey: "",
  sshPassword: "",
  remoteRoot: "",
  upstreamProxy: "",
  concurrency: "4",
};

export default function ExecProfilesPage() {
  const [profiles, setProfiles] = React.useState<ExecProfile[]>([]);
  const [rules, setRules] = React.useState<ExecRouteRule[]>([]);
  const [editor, setEditor] = React.useState<ProfileForm | null>(null);
  // Decoupled sheet open state (same fix as the projects page): closing only
  // flips sheetOpen; the form stays mounted so the close animation never
  // re-renders with a null editor and the sheet can't get stuck open.
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState<number | null>(null);
  const [rulePrefix, setRulePrefix] = React.useState("");
  const [ruleProfile, setRuleProfile] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const [p, r] = await Promise.all([api.execProfiles(), api.execRouteRules()]);
      setProfiles(p);
      setRules(r);
    } catch (e) {
      toast.error(t("Failed to load execution profiles: {error}", { error: (e as Error).message }));
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const openEdit = (p: ExecProfile) => {
    setEditor({
      id: p.id,
      name: p.name,
      host: p.host,
      port: String(p.port),
      username: p.username,
      authKind: p.auth_kind,
      sshKey: "",
      sshPassword: "",
      remoteRoot: p.remote_root,
      upstreamProxy: p.upstream_proxy,
      concurrency: String(p.concurrency),
    });
    setSheetOpen(true);
  };

  const save = async () => {
    if (!editor) return;
    setSaving(true);
    try {
      const body = {
        name: editor.name.trim(),
        kind: "ssh",
        host: editor.host.trim(),
        port: Number(editor.port) || 22,
        username: editor.username.trim(),
        auth_kind: editor.authKind,
        remote_root: editor.remoteRoot.trim(),
        upstream_proxy: editor.upstreamProxy.trim(),
        concurrency: Number(editor.concurrency) || 4,
        // Secrets: only sent when the operator typed a new one; an empty field
        // on edit keeps the stored secret.
        ...(editor.sshKey.trim() ? { ssh_key: editor.sshKey } : {}),
        ...(editor.sshPassword ? { ssh_password: editor.sshPassword } : {}),
      };
      if (editor.id == null) {
        await api.createExecProfile({ ...body, ssh_key: editor.sshKey, ssh_password: editor.sshPassword });
      } else {
        await api.updateExecProfile(editor.id, body);
      }
      setSheetOpen(false);
      await load();
    } catch (e) {
      toast.error(t("Failed to save the profile: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const toggle = async (p: ExecProfile) => {
    try {
      await api.updateExecProfile(p.id, { enabled: !p.enabled });
      await load();
    } catch (e) {
      toast.error(t("Failed to update the profile: {error}", { error: (e as Error).message }));
    }
  };

  const remove = async (p: ExecProfile) => {
    try {
      await api.deleteExecProfile(p.id);
      await load();
    } catch (e) {
      toast.error(t("Failed to delete the profile: {error}", { error: (e as Error).message }));
    }
  };

  const test = async (p: ExecProfile) => {
    setTesting(p.id);
    try {
      const r = await api.testExecProfile(p.id);
      if (r.ok) {
        toast.success(t("{name}: connected in {ms} ms — {remote}", { name: p.name, ms: r.latency_ms, remote: r.remote ?? "" }));
      } else {
        toast.error(t("{name}: {error}", { name: p.name, error: r.error ?? t("connection failed") }));
      }
      await load(); // a first connect pins the TOFU host key
    } catch (e) {
      toast.error(t("{name}: {error}", { name: p.name, error: (e as Error).message }));
    } finally {
      setTesting(null);
    }
  };

  const addRule = async () => {
    const prefix = rulePrefix.trim();
    const pid = Number(ruleProfile);
    if (!prefix || !pid) return;
    try {
      setRules(await api.putExecRouteRule(prefix, pid));
      setRulePrefix("");
    } catch (e) {
      toast.error(t("Failed to save the rule: {error}", { error: (e as Error).message }));
    }
  };

  const removeRule = async (r: ExecRouteRule) => {
    try {
      await api.deleteExecRouteRule(r.argv_prefix);
      await load();
    } catch (e) {
      toast.error(t("Failed to delete the rule: {error}", { error: (e as Error).message }));
    }
  };

  const profileName = (id: number) => profiles.find((p) => p.id === id)?.name ?? `#${id}`;

  return (
    <div className="flex flex-col gap-4 p-6">
      <Card>
        <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ServerIcon className="size-4 text-primary" /> {t("Execution profiles")}
            </CardTitle>
            <CardDescription>
              {t(
                "SSH execution targets agents can be routed to (external Kali VM, GPU hashcat box, client VMs). A task bound to a profile runs its shell commands there; the full transcript lands in the task activity log.",
              )}
            </CardDescription>
          </div>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setEditor({ ...emptyProfileForm });
              setSheetOpen(true);
            }}
          >
            <PlusIcon className="size-3.5" /> {t("Add profile")}
          </Button>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {profiles.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              {t("No execution profiles yet. Without one, all commands run in the default sandbox runner.")}
            </p>
          ) : (
            profiles.map((p) => (
              <div key={p.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-2 text-sm">
                <Switch checked={p.enabled} onCheckedChange={() => void toggle(p)} />
                <span className="font-medium">{p.name}</span>
                <code className="bg-muted rounded px-1.5 py-0.5 text-xs">
                  {p.username}@{p.host}:{p.port}
                </code>
                <Badge variant="secondary">{p.auth_kind === "key" ? t("key") : t("password")}</Badge>
                {p.upstream_proxy && (
                  <span className="text-muted-foreground text-xs">
                    {t("via {proxy}", { proxy: p.upstream_proxy })}
                  </span>
                )}
                <span className="text-muted-foreground text-xs">
                  {t("concurrency {n}", { n: p.concurrency })}
                </span>
                {p.host_key ? (
                  <span className="text-xs text-emerald-600 dark:text-emerald-400" title={p.host_key}>
                    {t("host key pinned")}
                  </span>
                ) : (
                  <span className="text-xs text-amber-600 dark:text-amber-400">{t("host key pinned on first connect")}</span>
                )}
                <span className="flex-1" />
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 text-xs"
                  disabled={testing === p.id}
                  onClick={() => void test(p)}
                >
                  {testing === p.id ? (
                    <RefreshCwIcon className="size-3 animate-spin" />
                  ) : (
                    <PlayIcon className="size-3" />
                  )}
                  {t("Test")}
                </Button>
                <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={() => openEdit(p)}>
                  {t("Edit")}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-6 shrink-0 px-1.5"
                  onClick={() => void remove(p)}
                >
                  <Trash2Icon className="size-3.5 text-red-500" />
                </Button>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            {t("Command routing rules")}
            <span className="text-muted-foreground text-xs font-normal">
              {t("(argv prefix → profile; longest match wins; e.g. hashcat → GPU box)")}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 w-48 text-sm"
              placeholder={t("e.g. hashcat")}
              value={rulePrefix}
              onChange={(e) => setRulePrefix(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void addRule();
              }}
            />
            <NativeSelect size="sm" value={ruleProfile} onChange={(e) => setRuleProfile(e.target.value)}>
              <NativeSelectOption value="">{t("Select a profile")}</NativeSelectOption>
              {profiles
                .filter((p) => p.enabled)
                .map((p) => (
                  <NativeSelectOption key={p.id} value={String(p.id)}>
                    {p.name}
                  </NativeSelectOption>
                ))}
            </NativeSelect>
            <Button size="sm" variant="outline" disabled={!rulePrefix.trim() || !ruleProfile} onClick={() => void addRule()}>
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
          </div>
          {rules.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {rules.map((r) => (
                <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <code className="bg-muted rounded px-1.5 py-0.5 text-xs">{r.argv_prefix}</code>
                  <span className="text-muted-foreground text-xs">→</span>
                  <span className="min-w-0 flex-1 text-sm">{profileName(r.profile_id)}</span>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    onClick={() => void removeRule(r)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-sm">
              {t("No routing rules. Per-task binding and these rules are the two automatic routes; the planner can also propose a per-intent profile with operator approval.")}
            </p>
          )}
        </CardContent>
      </Card>

      <Sheet open={sheetOpen} onOpenChange={setSheetOpen}>
        <SheetContent className="overflow-y-auto sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editor?.id == null ? t("Add execution profile") : t("Edit execution profile")}</SheetTitle>
            <SheetDescription>
              {t(
                "Credentials are stored encrypted and never shown again. The host key is pinned on the first connect (TOFU); verify it matches the server's key.",
              )}
            </SheetDescription>
          </SheetHeader>
          {editor && (
            <div className="flex flex-col gap-3 px-4 pb-4">
              <div className="flex flex-col gap-1.5">
                <Label>{t("Name (lowercase, e.g. kali-external)")}</Label>
                <Input value={editor.name} onChange={(e) => setEditor({ ...editor, name: e.target.value })} />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2 flex flex-col gap-1.5">
                  <Label>{t("Host")}</Label>
                  <Input value={editor.host} onChange={(e) => setEditor({ ...editor, host: e.target.value })} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Port")}</Label>
                  <Input value={editor.port} onChange={(e) => setEditor({ ...editor, port: e.target.value })} />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Username")}</Label>
                  <Input value={editor.username} onChange={(e) => setEditor({ ...editor, username: e.target.value })} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Auth")}</Label>
                  <NativeSelect
                    value={editor.authKind}
                    onChange={(e) => setEditor({ ...editor, authKind: e.target.value })}
                  >
                    <NativeSelectOption value="key">{t("Private key")}</NativeSelectOption>
                    <NativeSelectOption value="password">{t("Password")}</NativeSelectOption>
                  </NativeSelect>
                </div>
              </div>
              {editor.authKind === "key" ? (
                <div className="flex flex-col gap-1.5">
                  <Label>{t("SSH private key (PEM)")}</Label>
                  <Textarea
                    rows={6}
                    className="font-mono text-xs"
                    placeholder={editor.id == null ? "-----BEGIN OPENSSH PRIVATE KEY-----" : t("(unchanged — paste to replace)")}
                    value={editor.sshKey}
                    onChange={(e) => setEditor({ ...editor, sshKey: e.target.value })}
                  />
                </div>
              ) : (
                <div className="flex flex-col gap-1.5">
                  <Label>{t("SSH password")}</Label>
                  <Input
                    type="password"
                    placeholder={editor.id == null ? "" : t("(unchanged — type to replace)")}
                    value={editor.sshPassword}
                    onChange={(e) => setEditor({ ...editor, sshPassword: e.target.value })}
                  />
                </div>
              )}
              <div className="grid grid-cols-2 gap-2">
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Remote workspace root (optional)")}</Label>
                  <Input
                    placeholder="~/.artex/tasks"
                    value={editor.remoteRoot}
                    onChange={(e) => setEditor({ ...editor, remoteRoot: e.target.value })}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label>{t("Concurrency")}</Label>
                  <Input
                    value={editor.concurrency}
                    onChange={(e) => setEditor({ ...editor, concurrency: e.target.value })}
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label>{t("Upstream proxy (optional, e.g. http://squid:3128)")}</Label>
                <Input
                  value={editor.upstreamProxy}
                  onChange={(e) => setEditor({ ...editor, upstreamProxy: e.target.value })}
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setSheetOpen(false)}>
                  {t("Cancel")}
                </Button>
                <Button disabled={saving || !editor.name.trim() || !editor.host.trim() || !editor.username.trim()} onClick={() => void save()}>
                  {saving ? t("Saving…") : t("Save")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
