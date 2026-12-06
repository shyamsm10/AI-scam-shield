import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { ApiError } from "../../lib/api";

interface AuthModalProps {
  isOpen: boolean;
  initialMode: "login" | "register";
  onClose: () => void;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (email: string, fullName: string, password: string) => Promise<void>;
}

export function AuthModal({
  isOpen,
  initialMode,
  onClose,
  onLogin,
  onRegister,
}: AuthModalProps) {
  const [mode, setMode] = useState<"login" | "register">(initialMode);
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setMode(initialMode);
    setError(null);
  }, [initialMode, isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await onLogin(email, password);
      } else {
        await onRegister(email, fullName, password);
      }
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={onClose}
      className="modal-backdrop"
    >
      <motion.div
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.16 }}
        onClick={(e) => e.stopPropagation()}
        className="paper-modal"
      >
        <div className="sheet-head" style={{ marginBottom: "1.1rem" }}>
          <h2 id="auth-modal-title">
            {mode === "login" ? "Investigator Sign In" : "Register Archive Access"}
          </h2>
          <button
            type="button"
            className="paper-tag-btn"
            onClick={onClose}
            aria-label="Close authentication modal"
          >
            Close
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          {mode === "register" && (
            <div className="field">
              <label htmlFor="auth-fullname">Full Name</label>
              <input
                id="auth-fullname"
                type="text"
                required
                minLength={2}
                className="paper-input"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Alex Rivera"
              />
            </div>
          )}

          <div className="field">
            <label htmlFor="auth-email">Email Address</label>
            <input
              id="auth-email"
              type="email"
              required
              autoComplete="email"
              className="paper-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@company.com"
            />
          </div>

          <div className="field">
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              required
              minLength={mode === "register" ? 12 : 1}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              className="paper-input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={mode === "register" ? "12+ chars (upper, lower, number)" : "Enter password"}
            />
          </div>

          {error && (
            <div role="alert" className="paper-alert" style={{ marginTop: 0 }}>
              {error}
            </div>
          )}

          <button type="submit" disabled={submitting} className="submit-case" style={{ justifyContent: "center" }}>
            {submitting
              ? "Verifying…"
              : mode === "login"
                ? "Sign in"
                : "Create account"}
          </button>
        </form>

        <div style={{ marginTop: "1rem", fontSize: "0.75rem", color: "var(--ink-soft)", textAlign: "center" }}>
          {mode === "login" ? (
            <>
              Need a case archive?{" "}
              <button
                type="button"
                className="paper-tag-btn"
                onClick={() => {
                  setMode("register");
                  setError(null);
                }}
              >
                Create account
              </button>
            </>
          ) : (
            <>
              Already have an account?{" "}
              <button
                type="button"
                className="paper-tag-btn"
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
              >
                Sign in
              </button>
            </>
          )}
        </div>
      </motion.div>
    </div>
  );
}
