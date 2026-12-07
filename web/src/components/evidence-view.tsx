"use client";

import { t } from "@/i18n";

// EvidenceView renders a finding's evidence field readably. Workers store
// evidence as a JSON object ({"by": "work#3", "poc": "…", …}); dumping the raw
// JSON into a <pre> makes the list hard to scan, so parsed objects are split
// into a meta-chip row (short scalars) and labeled code blocks (long text,
// nested structures). Unparseable evidence falls back to the raw text.
export function EvidenceView({ evidence }: { evidence: string }) {
  const parsed = parseObject(evidence);
  if (!parsed) {
    return (
      <pre className="max-h-96 overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
        {evidence}
      </pre>
    );
  }
  const chips: [string, string][] = [];
  const blocks: [string, string][] = [];
  for (const [key, value] of Object.entries(parsed)) {
    if (value === null || value === undefined) continue;
    if (typeof value === "string") {
      if (value.includes("\n") || value.length > 120) {
        blocks.push([key, value]);
      } else if (value.trim()) {
        chips.push([key, value]);
      }
    } else if (typeof value === "number" || typeof value === "boolean") {
      chips.push([key, String(value)]);
    } else {
      blocks.push([key, JSON.stringify(value, null, 2)]);
    }
  }
  return (
    <div className="flex min-w-0 flex-col gap-2">
      {chips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {chips.map(([key, value]) => (
            <span key={key} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
              <span className="text-muted-foreground">{key}:</span> {value}
            </span>
          ))}
        </div>
      )}
      {blocks.map(([key, value]) => (
        <div key={key} className="min-w-0">
          <div className="mb-0.5 font-mono text-[0.7rem] text-muted-foreground uppercase">{key}</div>
          <pre className="max-h-96 overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {value}
          </pre>
        </div>
      ))}
      {chips.length === 0 && blocks.length === 0 && (
        <p className="text-xs text-muted-foreground">{t("(no evidence)")}</p>
      )}
    </div>
  );
}

function parseObject(raw: string): Record<string, unknown> | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  try {
    const value: unknown = JSON.parse(trimmed);
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return value as Record<string, unknown>;
    }
  } catch {
    // not JSON — fall through to the raw view
  }
  return null;
}
