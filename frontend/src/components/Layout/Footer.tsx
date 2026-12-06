export function Footer() {
  return (
    <footer
      style={{
        marginTop: "2.8rem",
        paddingTop: "1rem",
        borderTop: "1px solid var(--desk-border)",
        display: "flex",
        flexWrap: "wrap",
        justifyContent: "space-between",
        gap: "12px",
        fontSize: "0.72rem",
        color: "var(--desk-muted)",
      }}
    >
      <span>
        Public checks stay off the permanent ledger. Sign in only if you want a saved case archive.
      </span>
      <span className="case-no">FORM 7-A // SCAMSHIELD AI</span>
    </footer>
  );
}
