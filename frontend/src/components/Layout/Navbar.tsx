import type { RateLimitMeta, UserProfile } from "../../types/api";

interface NavbarProps {
  activeView: "scanner" | "history";
  onNavigate: (view: "scanner" | "history") => void;
  user: UserProfile | null;
  rateLimit: RateLimitMeta | null;
  onOpenAuth: (mode: "login" | "register") => void;
  onLogout: () => Promise<void>;
}

export function Navbar({
  activeView,
  onNavigate,
  user,
  rateLimit,
  onOpenAuth,
  onLogout,
}: NavbarProps) {
  return (
    <nav className="case-nav" aria-label="Primary navigation">
      <div className="case-nav-left">
        <button
          type="button"
          onClick={() => onNavigate("scanner")}
          className="case-brand"
          aria-label="ScamShield AI Home"
        >
          <span className="mark">ScamShield AI</span>
          <span>— threat intake</span>
        </button>

        <div className="case-nav-links">
          <button
            type="button"
            onClick={() => onNavigate("scanner")}
            className={`nav-tab ${activeView === "scanner" ? "nav-tab-active" : ""}`}
            aria-current={activeView === "scanner" ? "page" : undefined}
          >
            Case Intake
          </button>
          <button
            type="button"
            onClick={() => (user ? onNavigate("history") : onOpenAuth("login"))}
            className={`nav-tab ${activeView === "history" ? "nav-tab-active" : ""}`}
            aria-current={activeView === "history" ? "page" : undefined}
          >
            Case Archive
          </button>
        </div>
      </div>

      <div className="case-nav-right">
        <span className="case-no">
          {rateLimit ? `QUOTA ${rateLimit.remaining}/${rateLimit.limit}` : "CASE 2026-11408"}
        </span>

        {user ? (
          <>
            <span style={{ color: "var(--paper)" }}>{user.full_name}</span>
            <button
              type="button"
              className="desk-btn"
              onClick={() => void onLogout()}
              aria-label="Sign out"
            >
              Sign out
            </button>
          </>
        ) : (
          <>
            <button
              type="button"
              className="desk-btn"
              onClick={() => onOpenAuth("login")}
            >
              Sign in
            </button>
            <button
              type="button"
              className="desk-btn desk-btn-primary"
              onClick={() => onOpenAuth("register")}
            >
              Create account
            </button>
          </>
        )}
      </div>
    </nav>
  );
}
