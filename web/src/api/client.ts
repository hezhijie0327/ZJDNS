/** API client. Phase A: mock implementations; Phase B swaps to real fetch
 *  against /api/v1 (same shapes). VITE_MOCK=0 pnpm dev switches to fetch. */

import type {
  ClearResponse,
  ClearTarget,
  Profile,
  QueryLogFilter,
  QueryLogResponse,
  StatsResponse,
  StatusResponse,
} from "./types";
import { mockClear, mockLogin, mockProfile, mockQueryLog, mockStats, mockStatus } from "./mock";

const useMock = import.meta.env.VITE_MOCK !== "0";

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    ...init,
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`api ${path}: ${res.status}`);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const login = (password: string): Promise<void> =>
  useMock
    ? mockLogin(password)
    : api<void>("/api/v1/login", { method: "POST", body: JSON.stringify({ password }) });

export const logout = (): Promise<void> =>
  useMock ? Promise.resolve() : api<void>("/api/v1/logout", { method: "POST" });

export const profile = (): Promise<Profile> =>
  useMock ? mockProfile() : api<Profile>("/api/v1/profile");

export const stats = (): Promise<StatsResponse> =>
  useMock ? mockStats() : api<StatsResponse>("/api/v1/stats?window=24h");

export const queryLog = (filter: QueryLogFilter): Promise<QueryLogResponse> => {
  if (useMock) return mockQueryLog(filter);
  const q = new URLSearchParams();
  if (filter.search) q.set("search", filter.search);
  if (filter.result) q.set("result", filter.result);
  if (filter.protocol) q.set("protocol", filter.protocol);
  if (filter.qtype) q.set("qtype", filter.qtype);
  if (filter.rcode) q.set("rcode", filter.rcode);
  q.set("offset", String(filter.offset ?? 0));
  q.set("limit", String(filter.limit ?? 20));
  return api<QueryLogResponse>(`/api/v1/querylog?${q.toString()}`);
};

export const status = (): Promise<StatusResponse> =>
  useMock ? mockStatus() : api<StatusResponse>("/api/v1/status");

export const clear = (target: ClearTarget): Promise<ClearResponse> =>
  useMock
    ? mockClear(target)
    : api<ClearResponse>("/api/v1/clear", { method: "POST", body: JSON.stringify({ target }) });
