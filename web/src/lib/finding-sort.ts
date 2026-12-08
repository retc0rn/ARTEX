import type { Finding } from "@/lib/types";

export type FindingSortField = "severity" | "time";
export type FindingSortDirection = "asc" | "desc";

const SEVERITY_RANK: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function severityRank(finding: Finding): number {
  return SEVERITY_RANK[finding.severity.toLowerCase()] ?? 0;
}

function timestamp(finding: Finding): number {
  const value = Date.parse(finding.ts);
  return Number.isNaN(value) ? 0 : value;
}

/** Compare task findings, using newest-first as the severity tie-breaker. */
export function compareFindings(
  left: Finding,
  right: Finding,
  field: FindingSortField,
  direction: FindingSortDirection,
): number {
  const compared = field === "severity" ? severityRank(left) - severityRank(right) : timestamp(left) - timestamp(right);
  if (compared !== 0) return direction === "asc" ? compared : -compared;
  if (field === "severity") {
    const newest = timestamp(right) - timestamp(left);
    if (newest !== 0) return newest;
  }
  return right.id.localeCompare(left.id, undefined, { numeric: true });
}
