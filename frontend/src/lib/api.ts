import type {
  InputType,
  RateLimitMeta,
  ScanHistoryResponse,
  ScanResponse,
  TokenResponse,
  UserProfile,
  VerdictType,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || "/api/v1";

export class ApiError extends Error {
  status: number;
  retryAfter?: number;

  constructor(message: string, status: number, retryAfter?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

function readCookie(name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

let inMemoryAccessToken: string | null = null;
let refreshPromise: Promise<TokenResponse | null> | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

function extractRateLimit(headers: Headers): RateLimitMeta | null {
  const limit = Number(headers.get("x-ratelimit-limit"));
  const remaining = Number(headers.get("x-ratelimit-remaining"));
  const resetSeconds = Number(headers.get("x-ratelimit-reset"));
  if (!Number.isFinite(limit) || limit <= 0) return null;
  return {
    limit,
    remaining: Number.isFinite(remaining) ? remaining : 0,
    resetSeconds: Number.isFinite(resetSeconds) ? resetSeconds : 60,
  };
}

async function parseError(res: Response): Promise<ApiError> {
  const retryRaw = res.headers.get("retry-after");
  const retryAfter = retryRaw ? Number(retryRaw) : undefined;
  try {
    const body = (await res.json()) as { detail?: string };
    return new ApiError(body.detail || `Request failed (${res.status})`, res.status, retryAfter);
  } catch {
    return new ApiError(`Request failed with status ${res.status}`, res.status, retryAfter);
  }
}

export async function refreshAccessToken(): Promise<TokenResponse | null> {
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    const csrf = readCookie("scamshield_csrf");
    if (!csrf) return null;

    const res = await fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      credentials: "include",
      headers: {
        "X-CSRF-Token": csrf,
      },
    });
    if (!res.ok) {
      inMemoryAccessToken = null;
      return null;
    }
    const data = (await res.json()) as TokenResponse;
    inMemoryAccessToken = data.access_token;
    return data;
  })().finally(() => {
    refreshPromise = null;
  });

  return refreshPromise;
}

async function requestWithAuth<T>(
  path: string,
  init: RequestInit = {},
  retryOn401 = true
): Promise<{ data: T; rateLimit: RateLimitMeta | null }> {
  const headers = new Headers(init.headers);
  if (inMemoryAccessToken) {
    headers.set("Authorization", `Bearer ${inMemoryAccessToken}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });

  if (res.status === 401 && retryOn401 && inMemoryAccessToken) {
    const refreshed = await refreshAccessToken();
    if (refreshed) {
      return requestWithAuth<T>(path, init, false);
    }
  }

  if (!res.ok) {
    throw await parseError(res);
  }

  const data = (await res.json()) as T;
  return { data, rateLimit: extractRateLimit(res.headers) };
}

export const api = {
  async register(email: string, fullName: string, password: string): Promise<TokenResponse> {
    const { data } = await requestWithAuth<TokenResponse>(
      "/auth/register",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, full_name: fullName, password }),
      },
      false
    );
    inMemoryAccessToken = data.access_token;
    return data;
  },

  async login(email: string, password: string): Promise<TokenResponse> {
    const { data } = await requestWithAuth<TokenResponse>(
      "/auth/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      },
      false
    );
    inMemoryAccessToken = data.access_token;
    return data;
  },

  async logout(): Promise<void> {
    const csrf = readCookie("scamshield_csrf");
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: "POST",
        credentials: "include",
        headers: csrf ? { "X-CSRF-Token": csrf } : {},
      });
    } finally {
      inMemoryAccessToken = null;
    }
  },

  async me(): Promise<UserProfile> {
    const { data } = await requestWithAuth<UserProfile>("/auth/me");
    return data;
  },

  async scanText(
    content: string,
    context?: string
  ): Promise<{ result: ScanResponse; rateLimit: RateLimitMeta | null }> {
    const { data, rateLimit } = await requestWithAuth<ScanResponse>("/scans/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, context: context || null }),
    });
    return { result: data, rateLimit };
  },

  async scanUrl(url: string): Promise<{ result: ScanResponse; rateLimit: RateLimitMeta | null }> {
    const { data, rateLimit } = await requestWithAuth<ScanResponse>("/scans/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    return { result: data, rateLimit };
  },

  async scanImage(
    file: File,
    notes?: string
  ): Promise<{ result: ScanResponse; rateLimit: RateLimitMeta | null }> {
    const formData = new FormData();
    formData.append("file", file);
    if (notes && notes.trim()) {
      formData.append("notes", notes.trim());
    }
    const { data, rateLimit } = await requestWithAuth<ScanResponse>("/scans/image", {
      method: "POST",
      body: formData,
    });
    return { result: data, rateLimit };
  },

  async getHistory(params: {
    verdict?: VerdictType | "";
    inputType?: InputType | "";
    search?: string;
    limit?: number;
    offset?: number;
  }): Promise<ScanHistoryResponse> {
    const qs = new URLSearchParams();
    if (params.verdict) qs.set("verdict", params.verdict);
    if (params.inputType) qs.set("input_type", params.inputType);
    if (params.search?.trim()) qs.set("search", params.search.trim());
    qs.set("limit", String(params.limit ?? 20));
    qs.set("offset", String(params.offset ?? 0));
    const { data } = await requestWithAuth<ScanHistoryResponse>(`/scans/history?${qs.toString()}`);
    return data;
  },

  async deleteScan(scanId: string): Promise<void> {
    await requestWithAuth<{ message: string }>(`/scans/${scanId}`, {
      method: "DELETE",
    });
  },
};
