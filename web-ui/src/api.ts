const BASE = "";

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("dora_api_token");
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  return headers;
}

/** An answer that is not a success, with the message dora gave. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }

  toString() {
    return this.message;
  }
}

async function failure(res: Response): Promise<ApiError> {
  const text = await res.text();
  if (res.status === 401) {
    return new ApiError(401, "dora refused the API token. Set it on the Settings page.");
  }
  let message = text;
  try {
    message = JSON.parse(text).error.message ?? text;
  } catch {
    // not from dora, such as an error of a proxy
  }
  return new ApiError(res.status, `${res.status}: ${message}`);
}

async function get<T>(path: string, params?: Record<string, string>): Promise<T> {
  const url = new URL(path, window.location.origin);
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v) url.searchParams.set(k, v);
    }
  }
  const res = await fetch(`${BASE}${url.pathname}${url.search}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw await failure(res);
  return res.json();
}

export async function post<T>(path: string, body?: Record<string, unknown>): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: "POST",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw await failure(res);
  return res.json();
}

export interface HealthResponse {
  status: string;
  request_id: string;
}

export interface ReadinessResponse {
  status: "ready" | "not_ready";
  checks: { name: string; status: string; message?: string }[];
  request_id: string;
}

export interface ServerInfo {
  id: string;
  version: string;
  started_at: string;
  mode: string;
  api: { version: string; auth: string[] };
}

export interface MetricsSummary {
  uptime_seconds: number;
  in_flight: number;
  dhcpv4: ProtocolMetrics;
  dhcpv6: ProtocolMetrics;
}

export interface ProtocolMetrics {
  messages_received: number;
  messages_sent: number;
  errors: number;
}

export interface PaginationMeta {
  limit: number;
  offset: number;
  total: number;
  count: number;
  filters: Record<string, unknown>;
  sort: string[];
}

export type Family = "v4" | "v6";

export interface V4Lease {
  family: "v4";
  state: string;
  ip: string;
  network: string;
  client_id?: string;
  expires_at?: string;
  source?: string;
}

export interface V6Lease {
  family: "v6";
  state: string;
  lease_type: string;
  ip?: string;
  prefix?: string;
  network: string;
  client_id?: string;
  iaid?: number;
  expires_at?: string;
  source?: string;
}

export interface V4LeaseListResponse {
  meta: PaginationMeta;
  items: V4Lease[];
}

export interface V6LeaseListResponse {
  meta: PaginationMeta;
  items: V6Lease[];
}

export interface V4Reservation {
  family: "v4";
  ip: string;
  network?: string;
  source: string;
  match: Record<string, unknown>;
}

export interface V6Reservation {
  family: "v6";
  ip?: string;
  prefix?: string;
  network?: string;
  source: string;
  match: Record<string, unknown>;
}

export interface V4ReservationListResponse {
  meta: PaginationMeta;
  items: V4Reservation[];
}

export interface V6ReservationListResponse {
  meta: PaginationMeta;
  items: V6Reservation[];
}

export interface ConfigDocument {
  version: string;
  redacted: boolean;
  document: Record<string, unknown>;
}

export interface ConfigCandidate {
  candidate_id: string;
  status: "staged" | "validating" | "valid" | "invalid" | "activated" | "superseded";
  created_at: string;
  activated_at?: string;
  message?: string;
  validation?: { level: string; path?: string; message: string }[];
  document?: Record<string, unknown>;
}

export interface ConfigCandidateListResponse {
  meta: PaginationMeta;
  items: ConfigCandidate[];
}

export async function del<T>(path: string, body?: Record<string, unknown>): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: "DELETE",
    headers: { ...authHeaders(), "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw await failure(res);
  return res.json();
}

export const api = {
  health: () => get<HealthResponse>("/health"),
  ready: () => get<ReadinessResponse>("/ready"),
  server: () => get<ServerInfo>("/v1/server"),
  metricsSummary: () => get<MetricsSummary>("/v1/metrics/summary"),
  leasesV4: (params?: Record<string, string>) =>
    get<V4LeaseListResponse>("/v1/leases/v4", params),
  leasesV6: (params?: Record<string, string>) =>
    get<V6LeaseListResponse>("/v1/leases/v6", params),
  reservationsV4: (params?: Record<string, string>) =>
    get<V4ReservationListResponse>("/v1/reservations/v4", params),
  reservationsV6: (params?: Record<string, string>) =>
    get<V6ReservationListResponse>("/v1/reservations/v6", params),
  config: () => get<ConfigDocument>("/v1/config"),
  configCandidates: (params?: Record<string, string>) =>
    get<ConfigCandidateListResponse>("/v1/config/candidates", params),
  configCandidate: (id: string) =>
    get<ConfigCandidate>(`/v1/config/candidates/${id}`),
  releaseLease: (family: "v4" | "v6", ip: string) =>
    post<{ message: string }>("/v1/actions/release-lease", { family, ip }),
  activateConfig: (candidateId: string) =>
    post<{ message: string }>("/v1/actions/activate-config", { candidate_id: candidateId }),
  createReservation: (family: "v4" | "v6", reservation: Record<string, unknown>) =>
    post<{ message: string }>("/v1/actions/create-reservation", { family, reservation }),
  deleteReservation: (family: "v4" | "v6", ip: string) =>
    post<{ message: string }>("/v1/actions/delete-reservation", { family, ip }),
};

/** All items of a list, of which one request returns at most 1000. */
export async function listAll<T>(
  list: (params: Record<string, string>) => Promise<{ meta: PaginationMeta; items: T[] }>,
  params: Record<string, string> = {}
): Promise<T[]> {
  const items: T[] = [];
  for (;;) {
    const page = await list({ ...params, limit: "1000", offset: String(items.length) });
    items.push(...page.items);
    if (page.items.length === 0 || items.length >= page.meta.total) return items;
  }
}

/** Candidates staged since the last activation. Older ones are out of date. */
export function pendingCandidates(newestFirst: ConfigCandidate[]): ConfigCandidate[] {
  const active = newestFirst.findIndex((c) => c.status === "activated");
  return newestFirst
    .slice(0, active < 0 ? undefined : active)
    .filter((c) => ["staged", "valid", "validating"].includes(c.status));
}

/** What dora shows in place of a TSIG key. */
const REDACTED = "**REDACTED**";

/** Whether dora puts hidden TSIG keys back itself, as it does after 0.10.0. */
export function keepsHiddenKeys(version: string): boolean {
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (!match) return false;
  const [major, minor, patch] = match.slice(1).map(Number);
  return major > 0 || minor > 10 || (minor === 10 && patch > 0);
}

/**
 * Stage a changed config. dora hides the TSIG keys in the config it returns. A
 * version that doesn't put them back must not get such a config.
 */
export async function stageConfig(document: Record<string, unknown>) {
  if (JSON.stringify(document).includes(REDACTED)) {
    const { version } = await api.server();
    if (!keepsHiddenKeys(version)) {
      throw new Error(
        `This config has TSIG keys, which dora shows as "${REDACTED}". dora ${version} can't save it from here: ` +
          "enter the real keys in the editor on the Configuration page, change the config file, or update dora."
      );
    }
  }
  // it answers "accepted" for an invalid config too
  const { operation_id } = await post<{ operation_id: string }>("/v1/config/candidates", { document });
  const candidate = await api.configCandidate(operation_id);
  if (candidate.status === "invalid") {
    const reasons = (candidate.validation ?? []).map((finding) => finding.message);
    throw new Error(`dora rejects this config: ${reasons.join("; ") || "no reason given"}`);
  }
}

/**
 * The config to base an edit on: the staged one if there is one, as committing
 * the next candidate would otherwise drop the changes that this one has.
 */
export async function editableConfig(): Promise<{ config: ConfigDocument; staged: boolean }> {
  const [config, candidates] = await Promise.all([api.config(), api.configCandidates()]);
  const [newest] = pendingCandidates(candidates.items);
  if (!newest) return { config, staged: false };
  const { document } = await api.configCandidate(newest.candidate_id);
  return document ? { config: { ...config, document }, staged: true } : { config, staged: false };
}
