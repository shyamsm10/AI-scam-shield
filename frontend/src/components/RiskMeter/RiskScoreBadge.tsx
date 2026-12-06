import { verdictColorVars } from "../../lib/formatters";
import type { VerdictType } from "../../types/api";

interface RiskScoreBadgeProps {
  verdict: VerdictType;
  size?: "sm" | "md" | "lg";
}

export function RiskScoreBadge({ verdict, size = "md" }: RiskScoreBadgeProps) {
  const colors = verdictColorVars(verdict);
  const label = verdict === "Safe" ? "LOW RISK" : verdict.toUpperCase();

  return (
    <span className={`stamp ${colors.stampClass} ${size === "sm" ? "stamp-sm" : ""}`}>
      {label}
    </span>
  );
}
