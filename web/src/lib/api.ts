import { type AdminUser, useAuthStore } from "../store/auth";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export type AdminLoginResult =
  | {
      kind: "authenticated";
      access_token: string;
      expires_in: number;
      user: AdminUser;
    }
  | {
      kind: "mfa_required";
      challenge_token: string;
    };

export interface AdminDevice {
  id: string;
  peer_id: string;
  alias: string | null;
  hostname: string | null;
  os_username: string | null;
  platform: string | null;
  os: string | null;
  cpu: string | null;
  memory: string | null;
  client_version: string | null;
  last_ip: string | null;
  http_last_ip: string | null;
  status: "approved" | "pending" | "blocked";
  owner_user_id: string | null;
  owner_username: string | null;
  device_group_id: string | null;
  device_group_name: string | null;
  note: string | null;
  last_seen_at: string | null;
  http_last_seen_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface Paged<T> {
  total: number;
  data: T[];
}

export interface PresenceSnapshotItem {
  peer_id: string;
  last_ip: string;
  online: boolean;
  last_seen_utc: string;
}

export interface PresenceSnapshotResponse {
  boot_id: string;
  snapshot_seq: number;
  items: PresenceSnapshotItem[];
}

export interface OverviewResponse {
  devices: {
    total: number;
    approved: number;
    pending: number;
    blocked: number;
  };
  online_devices: number;
  active_sessions: number;
  users_total: number | null;
  boot_id: string;
  snapshot_seq: number;
}

export interface SetupInfoResponse {
  public_host: string | null;
  public_key: string;
  nat_port: number;
  rendezvous_port: number;
  relay_port: number;
  api_port: number;
  relay_servers: string[];
  always_use_relay: boolean;
}

export interface AbPeerItem {
  id: string;
  peer_id: string;
  alias: string;
  username: string;
  hostname: string;
  platform: string;
  has_password: boolean;
  force_always_relay: boolean;
  rdp_port: string;
  rdp_username: string;
  note: string;
  tags: string[];
  same_server: boolean;
}

export interface AbTagItem {
  name: string;
  color: number;
}

export interface PersonalAbResponse {
  guid: string;
  total: number;
  current: number;
  pageSize: number;
  peers: AbPeerItem[];
  tags: AbTagItem[];
}

export interface ActiveSessionItem {
  session_id: string;
  attempt_id: string;
  relay_uuid: string;
  source_peer_id: string | null;
  source_ip: string;
  target_peer_id: string;
  started_at: string;
  bytes_tx: number;
  bytes_rx: number;
  can_kick: boolean;
}

export interface ConnectionAuditItem {
  id: string;
  conn_id: string | null;
  session_id: string | null;
  source: string;
  conn_type: number | null;
  action: string | null;
  source_peer_id: string | null;
  source_name: string | null;
  source_ip: string | null;
  target_peer_id: string;
  relay_mode: string | null;
  bytes_tx: number | null;
  bytes_rx: number | null;
  opened_at: string;
  closed_at: string | null;
  duration_ms: number | null;
}

export interface SecurityAuditItem {
  id: string;
  event_type: string;
  actor_user_id: string | null;
  actor_username: string | null;
  actor_ip: string | null;
  target_type: string | null;
  target_id: string | null;
  created_at: string;
}

// ---------------------------------------------------------------------------
// M2-08: Cross-Tab Refresh Coordination (BroadcastChannel + Web Locks API)
// ---------------------------------------------------------------------------

type AuthBroadcastMessage =
  | { type: "session"; accessToken: string; user: AdminUser; ts: number }
  | { type: "logout"; ts: number };

let lastSyncedTokenTs = 0;

const authChannel: BroadcastChannel | null =
  typeof BroadcastChannel !== "undefined"
    ? new BroadcastChannel("cinderdesk_auth_sync")
    : null;

if (authChannel) {
  authChannel.onmessage = (ev: MessageEvent<AuthBroadcastMessage>) => {
    const msg = ev.data;
    if (!msg) return;
    if (msg.type === "session") {
      lastSyncedTokenTs = Math.max(lastSyncedTokenTs, msg.ts);
      useAuthStore.getState().setSession(msg.accessToken, msg.user);
    } else if (msg.type === "logout") {
      lastSyncedTokenTs = 0;
      useAuthStore.getState().clearSession();
    }
  };
}

export function broadcastSession(accessToken: string, user: AdminUser): void {
  const ts = Date.now();
  lastSyncedTokenTs = ts;
  authChannel?.postMessage({
    type: "session",
    accessToken,
    user,
    ts,
  } satisfies AuthBroadcastMessage);
}

export function broadcastLogout(): void {
  lastSyncedTokenTs = 0;
  authChannel?.postMessage({
    type: "logout",
    ts: Date.now(),
  } satisfies AuthBroadcastMessage);
}

let inflightRefresh: Promise<string | null> | null = null;

async function executeRefreshLocked(priorToken: string | null): Promise<string | null> {
  // If another tab refreshed while we waited on the Web Lock, reuse its fresh token
  // instead of double-spending the rotated HttpOnly refresh cookie!
  const current = useAuthStore.getState();
  if (
    current.accessToken &&
    current.accessToken !== priorToken &&
    Date.now() - lastSyncedTokenTs < 10_000
  ) {
    return current.accessToken;
  }

  try {
    const resp = await fetch("/admin/api/auth/refresh", {
      method: "POST",
      credentials: "include",
    });
    if (!resp.ok) {
      useAuthStore.getState().clearSession();
      broadcastLogout();
      return null;
    }
    const data = (await resp.json()) as AdminLoginResult;
    if (data.kind === "authenticated") {
      useAuthStore.getState().setSession(data.access_token, data.user);
      broadcastSession(data.access_token, data.user);
      return data.access_token;
    }
    useAuthStore.getState().clearSession();
    broadcastLogout();
    return null;
  } catch {
    useAuthStore.getState().setBootstrapped();
    return null;
  }
}

export async function refreshSession(): Promise<string | null> {
  if (inflightRefresh) return inflightRefresh;
  const priorToken = useAuthStore.getState().accessToken;
  inflightRefresh = (async () => {
    try {
      if (typeof navigator !== "undefined" && navigator.locks?.request) {
        return await navigator.locks.request(
          "cinderdesk_auth_refresh",
          () => executeRefreshLocked(priorToken),
        );
      }
      return await executeRefreshLocked(priorToken);
    } finally {
      inflightRefresh = null;
    }
  })();
  return inflightRefresh;
}

async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  retryOn401 = true,
): Promise<T> {
  const authBefore = useAuthStore.getState();
  const originUserId = authBefore.user?.id ?? null;
  const token = authBefore.accessToken;
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const resp = await fetch(path, {
    ...init,
    headers,
    credentials: "include",
  });

  if (resp.status === 401 && retryOn401) {
    const newToken = await refreshSession();
    if (newToken) {
      // M2-03: Never retry a request under a DIFFERENT authenticated identity!
      const nextUserId = useAuthStore.getState().user?.id ?? null;
      if (originUserId !== null && nextUserId !== originUserId) {
        throw new ApiError(
          401,
          "Session identity changed during refresh; original request aborted",
        );
      }
      return apiFetch<T>(path, init, false);
    }
  }

  const text = await resp.text();
  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    try {
      const parsed = JSON.parse(text) as { error?: string };
      if (parsed.error) message = parsed.error;
    } catch {
      if (text) message = text;
    }
    throw new ApiError(resp.status, message);
  }

  if (!text) return undefined as T;
  return JSON.parse(text) as T;
}

export const adminApi = {
  login: async (username: string, password: string) => {
    const res = await apiFetch<AdminLoginResult>(
      "/admin/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ username, password }),
      },
      false,
    );
    if (res.kind === "authenticated") {
      broadcastSession(res.access_token, res.user);
    }
    return res;
  },
  logout: async () => {
    const res = await apiFetch<{ ok: boolean }>(
      "/admin/api/auth/logout",
      { method: "POST" },
      false,
    );
    broadcastLogout();
    return res;
  },
  me: () => apiFetch<AdminUser>("/admin/api/auth/me"),
  issueSseTicket: (signal?: AbortSignal) =>
    apiFetch<{ ticket: string; expires_in: number }>(
      "/admin/api/events/ticket",
      { method: "POST", signal },
    ),
  presenceSnapshot: (signal?: AbortSignal) =>
    apiFetch<PresenceSnapshotResponse>("/admin/api/presence/snapshot", {
      signal,
    }),
  overview: () => apiFetch<OverviewResponse>("/admin/api/overview"),
  setup: () => apiFetch<SetupInfoResponse>("/admin/api/setup"),
  listDevices: (params?: {
    search?: string;
    status?: string;
    current?: number;
    pageSize?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.status) qs.set("status", params.status);
    if (params?.current) qs.set("current", String(params.current));
    if (params?.pageSize) qs.set("pageSize", String(params.pageSize));
    const q = qs.toString();
    return apiFetch<Paged<AdminDevice>>(
      `/admin/api/devices${q ? `?${q}` : ""}`,
    );
  },
  getDevice: (peerId: string) =>
    apiFetch<AdminDevice>(`/admin/api/devices/${encodeURIComponent(peerId)}`),
  updateDevice: (
    peerId: string,
    patch: {
      alias?: string | null;
      status?: "approved" | "pending" | "blocked";
      note?: string | null;
      owner_user_id?: string | null;
    },
  ) =>
    apiFetch<AdminDevice>(`/admin/api/devices/${encodeURIComponent(peerId)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  deleteDevice: (peerId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/devices/${encodeURIComponent(peerId)}`,
      { method: "DELETE" },
    ),
  listUsers: (search?: string, current = 1, pageSize = 100) => {
    const qs = new URLSearchParams({
      current: String(current),
      pageSize: String(pageSize),
    });
    if (search) qs.set("search", search);
    return apiFetch<Paged<AdminUser>>(`/admin/api/users?${qs.toString()}`);
  },
  createUser: (payload: {
    username: string;
    password: string;
    role: "admin" | "operator" | "user";
    display_name?: string;
    email?: string;
    note?: string;
  }) =>
    apiFetch<AdminUser>("/admin/api/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUser: (
    id: string,
    payload: {
      display_name?: string | null;
      email?: string | null;
      role?: "admin" | "operator" | "user";
      is_active?: boolean;
      password?: string;
      note?: string | null;
    },
  ) =>
    apiFetch<AdminUser>(`/admin/api/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteUser: (id: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/users/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  personalAb: (current = 1, pageSize = 200) => {
    const qs = new URLSearchParams({
      current: String(current),
      pageSize: String(pageSize),
    });
    return apiFetch<PersonalAbResponse>(
      `/admin/api/ab/personal?${qs.toString()}`,
    );
  },
  addPersonalAbPeer: (payload: {
    peer_id: string;
    alias?: string;
    note?: string;
    password?: string;
    force_always_relay?: boolean;
    tags?: string[];
  }) =>
    apiFetch<{ ok: boolean }>("/admin/api/ab/personal/peers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updatePersonalAbPeer: (
    peerId: string,
    payload: {
      alias?: string;
      note?: string;
      password?: string;
      force_always_relay?: boolean;
      tags?: string[];
    },
  ) =>
    apiFetch<{ ok: boolean }>(
      `/admin/api/ab/personal/peers/${encodeURIComponent(peerId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deletePersonalAbPeer: (peerId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/personal/peers/${encodeURIComponent(peerId)}`,
      { method: "DELETE" },
    ),
  addPersonalAbTag: (name: string, color?: number) =>
    apiFetch<{ ok: boolean }>("/admin/api/ab/personal/tags", {
      method: "POST",
      body: JSON.stringify({ name, color }),
    }),
  deletePersonalAbTag: (name: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/personal/tags/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    ),
  listSessions: () => apiFetch<Paged<ActiveSessionItem>>("/admin/api/sessions"),
  listConnAudits: (peerId?: string, limit = 50) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (peerId) qs.set("peer_id", peerId);
    return apiFetch<Paged<ConnectionAuditItem>>(
      `/admin/api/audits/connections?${qs.toString()}`,
    );
  },
  listSecurityAudits: (limit = 50) =>
    apiFetch<Paged<SecurityAuditItem>>(
      `/admin/api/audits/security?limit=${limit}`,
    ),
};
