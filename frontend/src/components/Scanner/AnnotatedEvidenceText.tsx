import type { RedFlag } from "../../types/api";

interface AnnotatedEvidenceTextProps {
  submittedText: string;
  redFlags: RedFlag[];
  activeFlagIndex: number | null;
  onSelectFlag: (index: number) => void;
  onReturnToEdit: () => void;
}

interface TextSegment {
  text: string;
  flagIndex: number | null;
  severity?: RedFlag["severity"];
}

function buildAnnotatedSegments(text: string, flags: RedFlag[]): TextSegment[] {
  const ranges: Array<{
    start: number;
    end: number;
    flagIndex: number;
    severity: RedFlag["severity"];
  }> = [];
  const lowerText = text.toLowerCase();

  flags.forEach((flag, idx) => {
    const rawEvidence = flag.evidence?.trim();
    if (!rawEvidence || rawEvidence.length < 3) return;
    if (
      rawEvidence.includes(" -> ") ||
      rawEvidence === "Instruction-override pattern quarantined"
    ) {
      return;
    }

    const pos = lowerText.indexOf(rawEvidence.toLowerCase());
    if (pos !== -1) {
      ranges.push({
        start: pos,
        end: pos + rawEvidence.length,
        flagIndex: idx,
        severity: flag.severity,
      });
    }
  });

  if (ranges.length === 0) {
    return [{ text, flagIndex: null }];
  }

  ranges.sort((a, b) => a.start - b.start || b.end - a.end);

  const segments: TextSegment[] = [];
  let cursor = 0;

  for (const r of ranges) {
    if (r.start < cursor) continue;
    if (r.start > cursor) {
      segments.push({ text: text.slice(cursor, r.start), flagIndex: null });
    }
    segments.push({
      text: text.slice(r.start, r.end),
      flagIndex: r.flagIndex,
      severity: r.severity,
    });
    cursor = r.end;
  }

  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), flagIndex: null });
  }

  return segments;
}

export function AnnotatedEvidenceText({
  submittedText,
  redFlags,
  activeFlagIndex,
  onSelectFlag,
  onReturnToEdit,
}: AnnotatedEvidenceTextProps) {
  const segments = buildAnnotatedSegments(submittedText, redFlags);

  return (
    <div>
      <div className="annotated-paper" aria-label="Annotated submission text">
        {segments.map((seg, i) => {
          if (seg.flagIndex === null) {
            return <span key={i}>{seg.text}</span>;
          }
          const isDanger = seg.severity === "critical" || seg.severity === "high";
          const isActive = activeFlagIndex === seg.flagIndex;
          return (
            <button
              key={i}
              type="button"
              onClick={() => onSelectFlag(seg.flagIndex!)}
              className={`phrase-mark ${isDanger ? "phrase-mark-danger" : "phrase-mark-amber"} ${isActive ? "phrase-mark-active" : ""}`}
              title={`Red flag: ${redFlags[seg.flagIndex]?.title ?? "Flagged phrase"}`}
            >
              {seg.text}
            </button>
          );
        })}
      </div>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginTop: "0.4rem",
          fontSize: "0.7rem",
          color: "var(--ink-soft)",
        }}
      >
        <span>Click an underlined phrase to highlight it in the evidence log.</span>
        <button
          type="button"
          className="paper-tag-btn"
          style={{ padding: "0.2rem 0.5rem" }}
          onClick={onReturnToEdit}
        >
          Edit text
        </button>
      </div>
    </div>
  );
}
