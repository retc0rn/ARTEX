"use client";

import * as React from "react";

import { UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ScanImport } from "@/lib/types";

const SCAN_FORMATS = [
  ["nessus-xml", "Nessus (.nessus)"],
  ["burp-xml", "Burp XML issues"],
  ["burp-json", "Burp JSON issues"],
  ["bloodhound-json", "BloodHound / SharpHound (zip or JSON)"],
  ["mobsf-json", "MobSF report_json"],
  ["nuclei-jsonl", "nuclei (-jsonl)"],
  ["httpx-jsonl", "httpx (-json)"],
  ["ffuf-json", "ffuf (-of json)"],
  ["nmap-xml", "nmap (-oX)"],
] as const;

// counterKeys renders the ingest result counters worth surfacing in the UI, in
// order; everything else stays in the raw JSON tooltip.
const counterKeys = [
  "events",
  "assets_written",
  "facts_written",
  "leads_written",
  "leads_existing",
  "evidence_written",
  "evidence_truncated",
  "bh_nodes",
  "bh_edges",
  "skipped",
  "truncated",
] as const;

function counterSummary(counters: Record<string, unknown> | undefined): string {
  if (!counters) return "";
  const parts: string[] = [];
  for (const key of counterKeys) {
    const v = counters[key];
    if (typeof v === "number" && (v > 0 || key === "events")) parts.push(`${key}=${v}`);
    if (v === true && key === "truncated") parts.push("truncated");
  }
  return parts.join("  ");
}

export function ImportsTab({ taskId }: { taskId: string }) {
  const [format, setFormat] = React.useState<string>("nessus-xml");
  const [file, setFile] = React.useState<File | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [imports, setImports] = React.useState<ScanImport[] | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const r = await api.listScanImports(taskId);
      setImports(r.imports ?? []);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const upload = async () => {
    if (!file || busy) return;
    setBusy(true);
    try {
      const result = await api.importScanExport(taskId, format, file);
      const summary = counterSummary(result);
      toast.success(t("Import complete: {summary}", { summary: summary || t("no records") }));
      setFile(null);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>{t("Import scanner results")}</CardTitle>
          <CardDescription>
            {t(
              "Upload a scanner export for this task. It is parsed server-side: hosts/ports/services become assets, medium+ claims become unverified leads the planner dispatches verification intents for, and request/response evidence (Burp) is preserved in the traffic store. Leads are not findings until an agent reproduces them.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          <Select value={format} onValueChange={setFormat}>
            <SelectTrigger size="sm" className="w-64">
              <SelectValue placeholder={t("Format")} />
            </SelectTrigger>
            <SelectContent>
              {SCAN_FORMATS.map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input
            type="file"
            className="w-72"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            aria-label={t("Scanner export file")}
          />
          <Button size="sm" onClick={() => void upload()} disabled={!file || busy}>
            <UploadIcon aria-hidden="true" />
            {busy ? t("Importing…") : t("Import")}
          </Button>
        </CardContent>
      </Card>

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{t("Failed to load imports: {error}", { error })}</AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("Import history")}</CardTitle>
        </CardHeader>
        <CardContent>
          {imports !== null && imports.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("No imports yet")}</EmptyTitle>
                <EmptyDescription>{t("Imported scanner exports for this task appear here.")}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : null}
          {imports !== null && imports.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("File")}</TableHead>
                  <TableHead>{t("Format")}</TableHead>
                  <TableHead>{t("Result")}</TableHead>
                  <TableHead>{t("When")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {imports.map((im) => (
                  <TableRow key={im.id}>
                    <TableCell className="max-w-64 truncate font-mono text-xs" title={im.file_name}>
                      {im.file_name}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">{im.format}</TableCell>
                    <TableCell className="max-w-md">
                      {im.error ? (
                        <span className="text-destructive text-xs">{im.error}</span>
                      ) : (
                        <span className="font-mono text-xs" title={JSON.stringify(im.counters)}>
                          {counterSummary(im.counters)}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                      {new Date(im.created_at).toLocaleString()}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
