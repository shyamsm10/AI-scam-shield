import { useState } from "react";
import { MotionConfig } from "framer-motion";
import { AuthModal } from "./components/Auth/AuthModal";
import { ScanHistoryDashboard } from "./components/Dashboard/ScanHistoryDashboard";
import { Footer } from "./components/Layout/Footer";
import { Navbar } from "./components/Layout/Navbar";
import { ScannerWorkbench } from "./components/Scanner/ScannerWorkbench";
import { AuthProvider, useAuth } from "./context/AuthContext";
import type { RateLimitMeta } from "./types/api";

function ScamShieldShell() {
  const { user, login, register, logout } = useAuth();
  const [activeView, setActiveView] = useState<"scanner" | "history">("scanner");
  const [rateLimit, setRateLimit] = useState<RateLimitMeta | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalMode, setAuthModalMode] = useState<"login" | "register">("login");

  const openAuth = (mode: "login" | "register") => {
    setAuthModalMode(mode);
    setAuthModalOpen(true);
  };

  return (
    <div className="wrap">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <Navbar
        activeView={activeView}
        onNavigate={(view) => setActiveView(view)}
        user={user}
        rateLimit={rateLimit}
        onOpenAuth={openAuth}
        onLogout={async () => {
          await logout();
          setActiveView("scanner");
        }}
      />

      <main id="main-content">
        <div className="hero">
          <div>
            <h1>
              {activeView === "scanner"
                ? "Is this message trying to rob you?"
                : "Case archive & past verdicts"}
            </h1>
            <p>
              {activeView === "scanner"
                ? "Paste the message, link, or screenshot. We read it the way a fraud investigator would — line by line — and tell you exactly what gave it away."
                : "Review saved submissions, inspect highlighted evidence, or clear old cases from your archive."}
            </p>
          </div>

          <div className="docket">
            <div className="docket-row">
              <span>Account mode</span>
              <b>{user ? "Saved archive active" : "Anonymous single check"}</b>
            </div>
            <div className="docket-row">
              <span>Checks remaining</span>
              <b>{rateLimit ? `${rateLimit.remaining} / ${rateLimit.limit}` : "10 / min (public)"}</b>
            </div>
            <div className="docket-row">
              <span>Target URL safety</span>
              <b>Server-isolated fetch</b>
            </div>
          </div>
        </div>

        {activeView === "scanner" ? (
          <ScannerWorkbench onRateLimitUpdate={setRateLimit} />
        ) : user ? (
          <ScanHistoryDashboard />
        ) : (
          <div className="ledger-card" style={{ padding: "2rem", textAlign: "center" }}>
            <p style={{ margin: "0 0 1rem 0", color: "var(--desk-soft)" }}>
              Sign in to view your saved case archive.
            </p>
            <button type="button" className="desk-btn desk-btn-primary" onClick={() => openAuth("login")}>
              Sign in
            </button>
          </div>
        )}
      </main>

      <Footer />

      <AuthModal
        isOpen={authModalOpen}
        initialMode={authModalMode}
        onClose={() => setAuthModalOpen(false)}
        onLogin={login}
        onRegister={register}
      />
    </div>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <AuthProvider>
        <ScamShieldShell />
      </AuthProvider>
    </MotionConfig>
  );
}

export default App;
