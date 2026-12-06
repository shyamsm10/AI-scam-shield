import { useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import { ApiError, api } from "../../lib/api";
import type { InputType, RateLimitMeta, ScanResponse } from "../../types/api";
import { AnnotatedEvidenceText } from "./AnnotatedEvidenceText";
import { ImageDropzone } from "./ImageDropzone";
import { ScanResultsPanel } from "./ScanResultsPanel";

interface ScannerWorkbenchProps {
  onRateLimitUpdate: (meta: RateLimitMeta) => void;
  onScanComplete?: () => void;
}

const SAMPLE_TEXT_PHISHING =
  "URGENT: Your Chase account will be suspended in 24 hours. Verify your identity now by entering your OTP and login details at https://chase-verify-alert.xyz/auth";

const SAMPLE_URL_PHISHING = "http://paypa1-security-verify.xyz/login";

const SAMPLE_SAFE_TEXT =
  "Hi, this is a reminder that your library books are due back on the 14th. You can renew online at your library's official website or call the front desk.";

function parseUrlAnatomy(raw: string): {
  scheme: string;
  host: string;
  path: string;
} | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    return {
      scheme: parsed.protocol.replace(":", ""),
      host: parsed.hostname,
      path: `${parsed.pathname}${parsed.search}` || "/",
    };
  } catch {
    return null;
  }
}

export function ScannerWorkbench({ onRateLimitUpdate, onScanComplete }: ScannerWorkbenchProps) {
  const [tab, setTab] = useState<InputType>("text");
  const [textContent, setTextContent] = useState("");
  const [channel, setChannel] = useState("Email");
  const [claimedSender, setClaimedSender] = useState("Unknown / not sure");
  const [urlInput, setUrlInput] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [imageNotes, setImageNotes] = useState("");

  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResponse | null>(null);
  const [lastScannedText, setLastScannedText] = useState("");
  const [showAnnotated, setShowAnnotated] = useState(false);
  const [activeFlagIndex, setActiveFlagIndex] = useState<number | null>(null);

  useEffect(() => {
    if (!imageFile) {
      setImagePreviewUrl(null);
      return;
    }
    const objectUrl = URL.createObjectURL(imageFile);
    setImagePreviewUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [imageFile]);

  const urlAnatomy = useMemo(() => parseUrlAnatomy(urlInput), [urlInput]);

  const runScan = async () => {
    setError(null);
    setActiveFlagIndex(null);
    setIsScanning(true);

    try {
      let response: { result: ScanResponse; rateLimit: RateLimitMeta | null };
      if (tab === "text") {
        if (textContent.trim().length < 5) {
          throw new Error("Please paste at least 5 characters of text to check.");
        }
        setLastScannedText(textContent);
        const contextStr = `${channel} (claims to be: ${claimedSender})`;
        response = await api.scanText(textContent, contextStr);
        setShowAnnotated(true);
      } else if (tab === "url") {
        if (!/^https?:\/\//i.test(urlInput.trim())) {
          throw new Error("URL must begin with http:// or https://");
        }
        response = await api.scanUrl(urlInput.trim());
      } else {
        if (!imageFile) {
          throw new Error("Please attach a screenshot image to check.");
        }
        response = await api.scanImage(imageFile, imageNotes);
      }

      setResult(response.result);
      if (response.rateLimit) {
        onRateLimitUpdate(response.rateLimit);
      }
      onScanComplete?.();
    } catch (err) {
      if (err instanceof ApiError || err instanceof Error) {
        setError(err.message);
      } else {
        setError("Something went wrong while opening the case.");
      }
    } finally {
      setIsScanning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runScan();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && !isScanning) {
      e.preventDefault();
      void runScan();
    }
  };

  const tabs: { id: InputType; label: string }[] = [
    { id: "text", label: "Text / Email" },
    { id: "url", label: "URL Inspector" },
    { id: "image", label: "Screenshot" },
  ];

  return (
    <div className="desk">
      {/* Left Cream Legal Intake Sheet */}
      <section aria-label="Scam submission workbench" className="sheet">
        <div className="sheet-head">
          <div style={{ display: "flex", alignItems: "baseline", gap: "0.75rem" }}>
            <h2>Submission</h2>
            <span style={{ fontSize: "0.72rem", color: "var(--ink-soft)" }}>form 7-A</span>
          </div>

          <div role="tablist" aria-label="Submission input type" className="sheet-tabs">
            {tabs.map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className="sheet-tab"
                onClick={() => {
                  setTab(item.id);
                  setError(null);
                }}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleSubmit} onKeyDown={handleKeyDown}>
          {tab === "text" && (
            <>
              <div className="field-row">
                <div className="field">
                  <label htmlFor="channel-select">Where did this arrive</label>
                  <select
                    id="channel-select"
                    value={channel}
                    onChange={(e) => setChannel(e.target.value)}
                  >
                    <option value="Email">Email</option>
                    <option value="SMS / text">SMS / text</option>
                    <option value="DM / social">DM / social</option>
                    <option value="Job / offer">Job / prize offer</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="claimed-select">Who it claims to be from</label>
                  <select
                    id="claimed-select"
                    value={claimedSender}
                    onChange={(e) => setClaimedSender(e.target.value)}
                  >
                    <option value="Unknown / not sure">Unknown / not sure</option>
                    <option value="A bank or financial service">A bank or financial service</option>
                    <option value="A delivery or shipping company">A delivery or shipping company</option>
                    <option value="An employer or recruiter">An employer or recruiter</option>
                  </select>
                </div>
              </div>

              <div className="intake-label">
                <label htmlFor="scam-text-input">Paste the message, link, or description</label>
                <span className="tabular">{textContent.length.toLocaleString()} / 20,000</span>
              </div>

              <div className="intake-wrap">
                {isScanning && (
                  <motion.div
                    className="scan-beam"
                    initial={{ top: "0%" }}
                    animate={{ top: ["0%", "96%", "0%"] }}
                    transition={{ duration: 1.35, repeat: Infinity, ease: "easeInOut" }}
                  />
                )}

                {showAnnotated && result && result.input_type === "text" && !isScanning ? (
                  <AnnotatedEvidenceText
                    submittedText={lastScannedText}
                    redFlags={result.red_flags}
                    activeFlagIndex={activeFlagIndex}
                    onSelectFlag={(idx) => setActiveFlagIndex(idx)}
                    onReturnToEdit={() => setShowAnnotated(false)}
                  />
                ) : (
                  <textarea
                    id="scam-text-input"
                    className="ruled-textarea"
                    maxLength={20000}
                    value={textContent}
                    onChange={(e) => {
                      setTextContent(e.target.value);
                      setShowAnnotated(false);
                    }}
                    placeholder="Your package is held at customs. Pay a $2.99 clearance fee within 3 hours to release it: bit.ly/xyz..."
                  />
                )}
              </div>

              <div className="tag-row">
                <button
                  type="button"
                  className="paper-tag-btn"
                  onClick={() => {
                    setTextContent(SAMPLE_TEXT_PHISHING);
                    setChannel("SMS / text");
                    setClaimedSender("A bank or financial service");
                    setShowAnnotated(false);
                    setResult(null);
                  }}
                >
                  Load a phishing SMS
                </button>
                <button
                  type="button"
                  className="paper-tag-btn"
                  onClick={() => {
                    setTextContent(SAMPLE_SAFE_TEXT);
                    setChannel("Email");
                    setClaimedSender("Unknown / not sure");
                    setShowAnnotated(false);
                    setResult(null);
                  }}
                >
                  Load a legitimate notice
                </button>
              </div>
            </>
          )}

          {tab === "url" && (
            <>
              <div style={{ marginBottom: "1rem" }}>
                <label
                  htmlFor="scam-url-input"
                  style={{ display: "block", color: "var(--ink-soft)", fontSize: "0.72rem", marginBottom: "0.3rem" }}
                >
                  Target website URL
                </label>
                <div className="intake-wrap">
                  {isScanning && (
                    <motion.div
                      className="scan-beam"
                      initial={{ top: "0%" }}
                      animate={{ top: ["0%", "92%", "0%"] }}
                      transition={{ duration: 1.2, repeat: Infinity, ease: "easeInOut" }}
                    />
                  )}
                  <input
                    id="scam-url-input"
                    type="url"
                    className="paper-input"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://example-login-verify.xyz"
                  />
                </div>
                <p style={{ margin: "0.5rem 0 0 0", fontSize: "0.72rem", color: "var(--ink-soft)" }}>
                  Inspected safely on our server so your browser never touches the target site.
                </p>
              </div>

              {urlAnatomy && (
                <div
                  style={{
                    border: "1px solid var(--ink-soft)",
                    padding: "0.65rem 0.8rem",
                    fontSize: "0.75rem",
                    marginBottom: "0.9rem",
                    background: "rgba(34, 31, 25, 0.04)",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", padding: "0.2rem 0", borderBottom: "1px dotted var(--ink-soft)" }}>
                    <span style={{ color: "var(--ink-soft)" }}>Scheme</span>
                    <span style={{ color: urlAnatomy.scheme === "http" ? "var(--red-paper)" : "var(--green-paper)", fontWeight: 600 }}>
                      {urlAnatomy.scheme}
                    </span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", padding: "0.2rem 0", borderBottom: "1px dotted var(--ink-soft)" }}>
                    <span style={{ color: "var(--ink-soft)" }}>Domain</span>
                    <span style={{ wordBreak: "break-all", textAlign: "right" }}>{urlAnatomy.host}</span>
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", padding: "0.2rem 0" }}>
                    <span style={{ color: "var(--ink-soft)" }}>Path</span>
                    <span style={{ wordBreak: "break-all", textAlign: "right" }}>{urlAnatomy.path}</span>
                  </div>
                </div>
              )}

              <div className="tag-row">
                <button
                  type="button"
                  className="paper-tag-btn"
                  onClick={() => {
                    setUrlInput(SAMPLE_URL_PHISHING);
                    setResult(null);
                  }}
                >
                  Load a lookalike PayPal URL
                </button>
                <button
                  type="button"
                  className="paper-tag-btn"
                  onClick={() => {
                    setUrlInput("https://example.com");
                    setResult(null);
                  }}
                >
                  Load example.com
                </button>
              </div>
            </>
          )}

          {tab === "image" && (
            <>
              <div className="intake-wrap" style={{ marginBottom: "1rem" }}>
                {isScanning && (
                  <motion.div
                    className="scan-beam"
                    initial={{ top: "0%" }}
                    animate={{ top: ["0%", "96%", "0%"] }}
                    transition={{ duration: 1.35, repeat: Infinity, ease: "easeInOut" }}
                  />
                )}
                <ImageDropzone
                  file={imageFile}
                  previewUrl={imagePreviewUrl}
                  onSelectFile={setImageFile}
                />
              </div>

              <div>
                <label
                  htmlFor="image-notes-input"
                  style={{ display: "block", color: "var(--ink-soft)", fontSize: "0.72rem", marginBottom: "0.3rem" }}
                >
                  Optional notes or text visible in the screenshot
                </label>
                <textarea
                  id="image-notes-input"
                  rows={3}
                  maxLength={2000}
                  className="ruled-textarea"
                  style={{ minHeight: "88px" }}
                  value={imageNotes}
                  onChange={(e) => setImageNotes(e.target.value)}
                  placeholder="Type any link, sender handle, or payment amount shown in the image..."
                />
              </div>
            </>
          )}

          {error && (
            <div role="alert" className="paper-alert">
              {error}
            </div>
          )}

          <div className="submit-row">
            <button type="submit" disabled={isScanning} className="submit-case">
              {isScanning ? "Inspecting…" : "Open the case"}
            </button>
            <span className="submit-hint">
              No account needed for a single check · Ctrl+Enter
            </span>
          </div>
        </form>
      </section>

      {/* Right Desk Evidence Log */}
      <ScanResultsPanel
        result={result}
        isScanning={isScanning}
        activeFlagIndex={activeFlagIndex}
        onSelectFlag={(idx) => setActiveFlagIndex(idx)}
      />
    </div>
  );
}
