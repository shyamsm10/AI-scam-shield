import { useId, useRef, useState } from "react";

interface ImageDropzoneProps {
  file: File | null;
  previewUrl: string | null;
  onSelectFile: (file: File | null) => void;
}

const ACCEPTED_MIME = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
const MAX_BYTES = 5 * 1024 * 1024;

export function ImageDropzone({ file, previewUrl, onSelectFile }: ImageDropzoneProps) {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragActive, setDragActive] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const handleCandidate = (candidate: File | null) => {
    setLocalError(null);
    if (!candidate) {
      onSelectFile(null);
      return;
    }
    if (!ACCEPTED_MIME.has(candidate.type)) {
      setLocalError("Only PNG, JPEG, WEBP, or GIF screenshots are permitted.");
      return;
    }
    if (candidate.size > MAX_BYTES) {
      setLocalError("Screenshot exceeds the 5 MB limit.");
      return;
    }
    onSelectFile(candidate);
  };

  return (
    <div>
      <div
        role="button"
        tabIndex={0}
        aria-label="Upload screenshot image for scam analysis"
        onClick={() => inputRef.current?.click()}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const dropped = e.dataTransfer.files?.[0] ?? null;
          handleCandidate(dropped);
        }}
        style={{
          border: `1px dashed ${dragActive ? "var(--red-paper)" : "var(--ink-soft)"}`,
          background: dragActive ? "rgba(163, 40, 30, 0.06)" : "rgba(34, 31, 25, 0.03)",
          padding: "1.25rem 1rem",
          textAlign: "center",
          cursor: "pointer",
        }}
      >
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept="image/png,image/jpeg,image/webp,image/gif"
          className="sr-only"
          onChange={(e) => handleCandidate(e.target.files?.[0] ?? null)}
        />

        {file && previewUrl ? (
          <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "0.75rem" }}>
            <img
              src={previewUrl}
              alt={`Selected screenshot preview: ${file.name}`}
              style={{
                maxHeight: "150px",
                maxWidth: "100%",
                border: "1px solid var(--ink-soft)",
                objectFit: "contain",
              }}
            />
            <div style={{ display: "flex", alignItems: "center", gap: "0.65rem", fontSize: "0.74rem" }}>
              <span>{file.name}</span>
              <span style={{ color: "var(--ink-soft)" }}>({Math.round(file.size / 1024)} KB)</span>
              <button
                type="button"
                className="paper-tag-btn"
                style={{ color: "var(--red-paper)", borderColor: "var(--red-paper)" }}
                onClick={(e) => {
                  e.stopPropagation();
                  handleCandidate(null);
                  if (inputRef.current) inputRef.current.value = "";
                }}
                aria-label="Remove selected screenshot"
              >
                Remove
              </button>
            </div>
          </div>
        ) : (
          <div>
            <div style={{ fontSize: "0.82rem", fontWeight: 600 }}>
              Attach exhibit — drop screenshot or click to browse
            </div>
            <div style={{ fontSize: "0.72rem", color: "var(--ink-soft)", marginTop: "0.3rem" }}>
              PNG, JPEG, WEBP, GIF up to 5 MB · camera EXIF metadata is stripped before inspection
            </div>
          </div>
        )}
      </div>

      {localError && (
        <p role="alert" style={{ color: "var(--red-paper)", fontSize: "0.75rem", marginTop: "0.5rem" }}>
          {localError}
        </p>
      )}
    </div>
  );
}
