import { useState } from "react";
import { motion } from "framer-motion";
import { severityLabel } from "../../lib/formatters";
import type { RedFlag, ScanResponse } from "../../types/api";
import { RiskMeter3D } from "../RiskMeter/RiskMeter3D";
import { RiskScoreBadge } from "../RiskMeter/RiskScoreBadge";

interface ScanResultsPanelProps {
  result: ScanResponse | null;
  isScanning: boolean;
  activeFlagIndex?: number | null;
  onSelectFlag?: (index: number | null) => void;
}

function severityLineClass(severity: RedFlag["severity"]): string {
  if (severity === "critical" || severity === "high") return "danger";
  if (severity === "medium") return "amber";
  return "safe";
}

function formatLogTimestamp(index: number): string {
  const sec = index === 0 ? 0 : Math.min(9, index);
  return `00:0${sec}`;
}

export function ScanResultsPanel({
  result,
  isScanning,
  activeFlagIndex = null,
  onSelectFlag,
}: ScanResultsPanelProps) {
  const [showTelemetry, setShowTelemetry] = useState(false);

  const statusText = isScanning
    ? "analyzing…"
    : result
      ? "verdict reached"
      : "standing by";

  return (
    <aside className="log" aria-label="Evidence log" aria-live="polite">
      <div className="log-head">
        <span>Evidence log</span>
        <span>{statusText}</span>
      </div>

      <RiskMeter3D
        verdict={result?.verdict ?? null}
        confidenceScore={result?.confidence_score ?? null}
        redFlags={result?.red_flags ?? []}
        isScanning={isScanning}
      />

      {!result && !isScanning && (
        <div style={{ fontSize: "0.78rem", color: "var(--desk-muted)", lineHeight: 1.7 }}>
          <div className="log-line">
            <span className="t">00:00</span>
            <span>Awaiting exhibit on form 7-A…</span>
          </div>
          <div className="log-line">
            <span className="t">--:--</span>
            <span>Checks lookalike links, urgency pressure, code requests, and payment traps.</span>
          </div>
        </div>
      )}

      {isScanning && (
        <div>
          <div className="log-line">
            <span className="t">00:00</span>
            <span>Scanning sender, links, and wording…</span>
          </div>
        </div>
      )}

      {result && !isScanning && (
        <div>
          {/* Chronological Evidence Log Lines */}
          <div className="log-line">
            <span className="t">00:00</span>
            <span>
              Opened {result.input_type} inspection ({result.analysis_mode})
            </span>
          </div>

          {result.red_flags.length === 0 ? (
            <div className="log-line safe">
              <span className="t">00:01</span>
              <span className="flag">No scam, credential-theft, or spoofed-domain flags triggered</span>
            </div>
          ) : (
            result.red_flags.map((flag, idx) => {
              const cls = severityLineClass(flag.severity);
              const isHighlighted = activeFlagIndex === idx;
              return (
                <motion.div
                  key={`${flag.category}-${idx}`}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.22, delay: Math.min(idx * 0.08, 0.4) }}
                  className={`log-line ${cls} ${isHighlighted ? "log-line-active" : ""}`}
                  onClick={() => onSelectFlag?.(isHighlighted ? null : idx)}
                  style={{ cursor: onSelectFlag ? "pointer" : "default" }}
                >
                  <span className="t">{formatLogTimestamp(idx + 1)}</span>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="flag">
                      FLAG [{severityLabel(flag.severity)}] — {flag.title}
                    </div>
                    <div style={{ color: "var(--desk-soft)", fontSize: "0.74rem", marginTop: "0.15rem" }}>
                      {flag.explanation}
                    </div>
                    {flag.evidence && (
                      <div
                        style={{
                          color: "var(--paper)",
                          fontSize: "0.71rem",
                          marginTop: "0.25rem",
                          wordBreak: "break-all",
                        }}
                      >
                        &gt; {flag.evidence}
                      </div>
                    )}
                  </div>
                </motion.div>
              );
            })
          )}

          {/* Rubber Stamp Verdict */}
          <motion.div
            className="verdict"
            initial={{ opacity: 0, scale: 1.04 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.2 }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.75rem" }}>
              <RiskScoreBadge verdict={result.verdict} size="md" />
              <span className="tabular" style={{ fontSize: "0.76rem", color: "var(--desk-soft)" }}>
                {result.confidence_score}% confidence
              </span>
            </div>

            <p style={{ fontSize: "0.79rem", lineHeight: 1.6, color: "var(--desk-soft)", margin: "0 0 1rem 0" }}>
              {result.summary}
            </p>

            {/* Next Steps */}
            <div style={{ borderTop: "1px dotted #3a3827", paddingTop: "0.85rem" }}>
              <div style={{ fontSize: "0.7rem", color: "var(--desk-muted)", marginBottom: "0.45rem", textTransform: "uppercase" }}>
                Recommended next steps
              </div>
              <ul
                style={{
                  margin: 0,
                  paddingLeft: "1.1rem",
                  fontSize: "0.76rem",
                  color: "var(--paper)",
                  lineHeight: 1.65,
                }}
              >
                {result.next_steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
            </div>

            {/* Technical Telemetry Toggle */}
            <div style={{ marginTop: "1rem", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <button
                type="button"
                className="desk-btn"
                onClick={() => setShowTelemetry((prev) => !prev)}
                aria-expanded={showTelemetry}
              >
                {showTelemetry ? "Hide raw telemetry" : "Inspect raw telemetry"}
              </button>
              {result.cached && (
                <span style={{ fontSize: "0.68rem", color: "var(--desk-muted)" }}>CACHED HIT</span>
              )}
            </div>

            {showTelemetry && (
              <pre
                style={{
                  marginTop: "0.75rem",
                  padding: "0.75rem",
                  background: "var(--desk)",
                  border: "1px solid var(--desk-border)",
                  fontSize: "0.7rem",
                  color: "var(--desk-soft)",
                  overflowX: "auto",
                }}
              >
                {JSON.stringify(result.technical_signals, null, 2)}
              </pre>
            )}
          </motion.div>
        </div>
      )}
    </aside>
  );
}
