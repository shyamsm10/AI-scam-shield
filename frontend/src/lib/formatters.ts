import type { SeverityType, VerdictType } from "../types/api";

export function formatRelativeTime(isoDate: string): string {
  const date = new Date(isoDate);
  const diffMs = Date.now() - date.getTime();
  const diffSec = Math.floor(diffMs / 1000);
  if (diffSec < 60) return "just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

export function verdictColorVars(verdict: VerdictType): {
  stampClass: string;
  hex: string;
  textColor: string;
} {
  switch (verdict) {
    case "Safe":
      return {
        stampClass: "stamp-safe",
        hex: "#74B486",
        textColor: "var(--green-desk)",
      };
    case "Suspicious":
      return {
        stampClass: "stamp-amber",
        hex: "#DFB052",
        textColor: "var(--amber-desk)",
      };
    case "Dangerous":
      return {
        stampClass: "stamp-danger",
        hex: "#EB6B5E",
        textColor: "var(--red-desk)",
      };
  }
}

export function severityLabel(severity: SeverityType): string {
  switch (severity) {
    case "critical":
      return "CRITICAL";
    case "high":
      return "HIGH";
    case "medium":
      return "MEDIUM";
    case "low":
      return "LOW";
  }
}
