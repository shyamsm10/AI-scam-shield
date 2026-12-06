import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../../lib/api";
import { formatRelativeTime } from "../../lib/formatters";
import type { InputType, ScanHistoryResponse, ScanResponse, VerdictType } from "../../types/api";
import { RiskScoreBadge } from "../RiskMeter/RiskScoreBadge";
import { ScanDetailModal } from "./ScanDetailModal";

export function ScanHistoryDashboard() {
  const [data, setData] = useState<ScanHistoryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [verdictFilter, setVerdictFilter] = useState<VerdictType | "">("");
  const [typeFilter, setTypeFilter] = useState<InputType | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedScan, setSelectedScan] = useState<ScanResponse | null>(null);

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getHistory({
        verdict: verdictFilter,
        inputType: typeFilter,
        search: searchQuery,
        limit: 30,
        offset: 0,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load saved cases.");
    } finally {
      setLoading(false);
    }
  }, [verdictFilter, typeFilter, searchQuery]);

  useEffect(() => {
    void fetchHistory();
  }, [fetchHistory]);

  const handleDelete = async (id: string) => {
    try {
      await api.deleteScan(id);
      if (selectedScan?.id === id) setSelectedScan(null);
      await fetchHistory();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to delete case.");
    }
  };

  const stats = data?.stats ?? { Safe: 0, Suspicious: 0, Dangerous: 0 };
  const totalSaved = stats.Safe + stats.Suspicious + stats.Dangerous;

  return (
    <section aria-label="Scan history dashboard" style={{ display: "flex", flexDirection: "column", gap: "1.35rem" }}>
      {/* Docket Breakdown */}
      <div className="docket" style={{ maxWidth: "520px" }}>
        <div className="docket-row">
          <span>Saved cases in archive</span>
          <b>{totalSaved}</b>
        </div>
        <div className="docket-row">
          <span>Dangerous verdicts</span>
          <b style={{ color: "var(--red-desk)" }}>{stats.Dangerous}</b>
        </div>
        <div className="docket-row">
          <span>Suspicious / low-risk</span>
          <b>
            {stats.Suspicious} / {stats.Safe}
          </b>
        </div>
      </div>

      {/* Filter Bar */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "0.75rem",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.65rem", flex: 1 }}>
          <input
            type="search"
            aria-label="Search scan history"
            placeholder="Filter cases by preview or summary…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            style={{
              minWidth: "240px",
              flex: "1 1 240px",
              background: "var(--desk-2)",
              border: "1px solid var(--desk-border)",
              color: "var(--paper)",
              padding: "0.45rem 0.7rem",
              fontSize: "0.8rem",
            }}
          />

          <select
            aria-label="Filter by verdict"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as VerdictType | "")}
            style={{
              background: "var(--desk-2)",
              border: "1px solid var(--desk-border)",
              color: "var(--paper)",
              padding: "0.45rem 0.7rem",
              fontSize: "0.78rem",
            }}
          >
            <option value="">All verdicts</option>
            <option value="Dangerous">Dangerous</option>
            <option value="Suspicious">Suspicious</option>
            <option value="Safe">Safe</option>
          </select>

          <select
            aria-label="Filter by input type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as InputType | "")}
            style={{
              background: "var(--desk-2)",
              border: "1px solid var(--desk-border)",
              color: "var(--paper)",
              padding: "0.45rem 0.7rem",
              fontSize: "0.78rem",
            }}
          >
            <option value="">All exhibits</option>
            <option value="text">Text / Email</option>
            <option value="url">URL</option>
            <option value="image">Screenshot</option>
          </select>
        </div>

        <button type="button" className="desk-btn" onClick={() => void fetchHistory()}>
          Refresh ledger
        </button>
      </div>

      {error && (
        <div
          role="alert"
          style={{
            padding: "0.65rem 0.85rem",
            border: "1px solid var(--red-desk)",
            color: "var(--red-desk)",
            fontSize: "0.78rem",
          }}
        >
          {error}
        </div>
      )}

      {/* Case Archive Table */}
      <div className="ledger-card" style={{ overflowX: "auto" }}>
        {loading ? (
          <div style={{ padding: "2rem", textAlign: "center", color: "var(--desk-muted)" }}>
            Loading case archive…
          </div>
        ) : !data || data.items.length === 0 ? (
          <div style={{ padding: "2.2rem", textAlign: "center", color: "var(--desk-muted)" }}>
            No matching cases found. Open a case in Case Intake to save it here.
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Stamp</th>
                <th>Exhibit</th>
                <th>Preview</th>
                <th>Confidence</th>
                <th>Opened</th>
                <th style={{ textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={item.id}>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <RiskScoreBadge verdict={item.verdict} size="sm" />
                  </td>
                  <td style={{ color: "var(--desk-muted)" }}>{item.input_type.toUpperCase()}</td>
                  <td
                    style={{
                      maxWidth: "380px",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                    title={item.input_preview}
                  >
                    {item.input_preview}
                  </td>
                  <td className="tabular">{item.confidence_score}%</td>
                  <td style={{ color: "var(--desk-muted)", whiteSpace: "nowrap" }}>
                    {formatRelativeTime(item.created_at)}
                  </td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <button
                      type="button"
                      className="desk-btn"
                      style={{ marginRight: "0.4rem" }}
                      onClick={() => setSelectedScan(item)}
                      aria-label={`Inspect scan ${item.input_preview}`}
                    >
                      Inspect
                    </button>
                    <button
                      type="button"
                      className="desk-btn"
                      style={{ color: "var(--red-desk)", borderColor: "var(--red-desk)" }}
                      onClick={() => void handleDelete(item.id)}
                      aria-label={`Delete scan ${item.input_preview}`}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <ScanDetailModal scan={selectedScan} onClose={() => setSelectedScan(null)} />
    </section>
  );
}
