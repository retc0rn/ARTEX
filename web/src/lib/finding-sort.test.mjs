import assert from "node:assert/strict";
import test from "node:test";

const { compareFindings } = await import("./finding-sort.ts");

function finding(id, severity, ts) {
  return { id, severity, ts };
}

const critical = finding("1", "critical", "2026-12-08T10:00:00Z");
const highOld = finding("2", "high", "2026-12-07T10:00:00Z");
const highNew = finding("3", "high", "2026-12-08T09:00:00Z");
const medium = finding("4", "medium", "2026-12-08T11:00:00Z");
const low = finding("5", "low", "2026-12-08T12:00:00Z");
const unknown = finding("6", "info", "2026-12-08T13:00:00Z");

test("severity descending puts critical first and low before unknown severities", () => {
  const items = [low, medium, highOld, critical, unknown, highNew];
  items.sort((a, b) => compareFindings(a, b, "severity", "desc"));
  assert.deepEqual(
    items.map((item) => item.id),
    ["1", "3", "2", "4", "5", "6"],
  );
});

test("severity ascending reverses severity but keeps newest first within a tier", () => {
  const items = [critical, highOld, low, highNew, medium];
  items.sort((a, b) => compareFindings(a, b, "severity", "asc"));
  assert.deepEqual(
    items.map((item) => item.id),
    ["5", "4", "3", "2", "1"],
  );
});

test("time sorting retains its ascending and descending behavior", () => {
  const items = [critical, highOld, highNew];
  items.sort((a, b) => compareFindings(a, b, "time", "desc"));
  assert.deepEqual(
    items.map((item) => item.id),
    ["1", "3", "2"],
  );
  items.sort((a, b) => compareFindings(a, b, "time", "asc"));
  assert.deepEqual(
    items.map((item) => item.id),
    ["2", "3", "1"],
  );
});
