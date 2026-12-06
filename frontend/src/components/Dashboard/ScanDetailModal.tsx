import { useEffect } from "react";
import { motion } from "framer-motion";
import type { ScanResponse } from "../../types/api";
import { ScanResultsPanel } from "../Scanner/ScanResultsPanel";

interface ScanDetailModalProps {
  scan: ScanResponse | null;
  onClose: () => void;
}

export function ScanDetailModal({ scan, onClose }: ScanDetailModalProps) {
  useEffect(() => {
    if (!scan) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [scan, onClose]);

  if (!scan) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Scan detail inspection"
      onClick={onClose}
      className="modal-backdrop"
    >
      <motion.div
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.16 }}
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%",
          maxWidth: "680px",
          maxHeight: "90vh",
          overflowY: "auto",
          background: "var(--desk-2)",
          border: "1px solid var(--desk-border)",
          padding: "1.25rem",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            paddingBottom: "0.75rem",
            marginBottom: "1rem",
            borderBottom: "1px solid var(--desk-border)",
          }}
        >
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: "0.7rem", color: "var(--desk-muted)" }}>
              CASE ID // {scan.id}
            </div>
            <div
              style={{
                fontSize: "0.82rem",
                color: "var(--paper)",
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {scan.input_preview}
            </div>
          </div>
          <button
            type="button"
            className="desk-btn"
            onClick={onClose}
            aria-label="Close scan details"
          >
            Close [Esc]
          </button>
        </div>

        <ScanResultsPanel result={scan} isScanning={false} />
      </motion.div>
    </div>
  );
}
