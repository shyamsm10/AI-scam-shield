export type VerdictType = "Safe" | "Suspicious" | "Dangerous";
export type SeverityType = "low" | "medium" | "high" | "critical";
export type InputType = "text" | "url" | "image";

export interface RedFlag {
  category: string;
  title: string;
  explanation: string;
  severity: SeverityType;
  evidence: string | null;
}

export interface ScanResponse {
  id: string;
  input_type: InputType;
  input_preview: string;
  verdict: VerdictType;
  confidence_score: number;
  summary: string;
  red_flags: RedFlag[];
  next_steps: string[];
  technical_signals: Record<string, unknown>;
  analysis_mode: string;
  cached: boolean;
  created_at: string;
}

export interface ScanHistoryResponse {
  items: ScanResponse[];
  total: number;
  limit: number;
  offset: number;
  stats: {
    Safe: number;
    Suspicious: number;
    Dangerous: number;
  };
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserProfile;
}

export interface RateLimitMeta {
  limit: number;
  remaining: number;
  resetSeconds: number;
}
