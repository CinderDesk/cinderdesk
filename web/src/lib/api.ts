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
// M2-08 / P1-2: Cross-Tab Session Serialization (Web Locks + localStorage fallback + BroadcastChannel)
// ---------------------------------------------------------------------------

type AuthBroadcastMessage =
  | {
      type: "session";
      accessToken: string;
      user: AdminUser;
      ts: number;
      tabId: string;
    }
  | { type: "logout"; ts: number; tabId: string };

interface SessionSyncMarker {
  type: "session" | "logout";
  ts: number;
  tabId: string;
  userId?: string;
}

const AUTH_LOCK_NAME = "cinderdesk_auth_session";
const AUTH_FALLBACK_LOCK_KEY = "cinderdesk_auth_session_lock";
const AUTH_SYNC_MARKER_KEY = "cinderdesk_auth_sync_marker";

const TAB_ID: string =
  typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `tab-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

// Monotonic per-tab session epoch & total-order (ts, tabId) watermark prevent
// stale in-flight refresh responses or same-millisecond cross-tab broadcasts from
// overwriting a newer login or logout state.
let sessionEpoch = 0;
let lastSyncedTokenTs = 0;
let lastBroadcastTs = 0;
let lastBroadcastTabId = "";

function isNewerOrder(
  ts: number,
  tabId: string,
  prevTs: number,
  prevTabId: string,
): boolean {
  if (ts !== prevTs) return ts > prevTs;
  return tabId >= prevTabId;
}

function readSyncMarker(): SessionSyncMarker | null {
  try {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(AUTH_SYNC_MARKER_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SessionSyncMarker>;
    if (
      (parsed.type === "session" || parsed.type === "logout") &&
      typeof parsed.ts === "number" &&
      typeof parsed.tabId === "string"
    ) {
      return parsed as SessionSyncMarker;
    }
  } catch {
    // Ignore storage access errors in restricted privacy modes
  }
  return null;
}

function writeSyncMarker(marker: SessionSyncMarker): void {
  try {
    if (typeof localStorage === "undefined") return;
    localStorage.setItem(AUTH_SYNC_MARKER_KEY, JSON.stringify(marker));
  } catch {
    // Ignore storage access errors in restricted privacy modes
  }
}

function nextBroadcastTs(): number {
  const marker = readSyncMarker();
  const base = Math.max(Date.now(), lastBroadcastTs, marker?.ts ?? 0);
  lastBroadcastTs = base + 1;
  lastBroadcastTabId = TAB_ID;
  return lastBroadcastTs;
}

const authChannel: BroadcastChannel | null =
  typeof BroadcastChannel !== "undefined"
    ? new BroadcastChannel("cinderdesk_auth_sync")
    : null;

if (authChannel) {
  authChannel.onmessage = (ev: MessageEvent<AuthBroadcastMessage>) => {
    const msg = ev.data;
    if (!msg || typeof msg.ts !== "number") return;
    const senderTab = typeof msg.tabId === "string" ? msg.tabId : "";
    if (!isNewerOrder(msg.ts, senderTab, lastBroadcastTs, lastBroadcastTabId)) {
      return;
    }
    lastBroadcastTs = msg.ts;
    lastBroadcastTabId = senderTab;
    sessionEpoch += 1;
    if (msg.type === "session") {
      lastSyncedTokenTs = Math.max(lastSyncedTokenTs, msg.ts);
      useAuthStore.getState().setSession(msg.accessToken, msg.user);
    } else if (msg.type === "logout") {
      lastSyncedTokenTs = 0;
      useAuthStore.getState().clearSession();
    }
  };
}

// Fallback cross-tab session & logout propagation when BroadcastChannel is unavailable.
if (typeof window !== "undefined") {
  window.addEventListener("storage", (ev: StorageEvent) => {
    if (ev.key !== AUTH_SYNC_MARKER_KEY || !ev.newValue) return;
    try {
      const marker = JSON.parse(ev.newValue) as Partial<SessionSyncMarker>;
      if (
        (marker.type !== "session" && marker.type !== "logout") ||
        typeof marker.ts !== "number" ||
        typeof marker.tabId !== "string" ||
        marker.tabId === TAB_ID
      ) {
        return;
      }
      if (
        !isNewerOrder(
          marker.ts,
          marker.tabId,
          lastBroadcastTs,
          lastBroadcastTabId,
        )
      ) {
        return;
      }
      lastBroadcastTs = marker.ts;
      lastBroadcastTabId = marker.tabId;
      if (marker.type === "logout") {
        lastSyncedTokenTs = 0;
        sessionEpoch += 1;
        useAuthStore.getState().clearSession();
      } else if (marker.type === "session" && !authChannel) {
        // Without BroadcastChannel, clear any superseded principal immediately and
        // refresh via the shared HttpOnly cookie so this tab converges to the new subject.
        const currentUserId = useAuthStore.getState().user?.id;
        if (marker.userId && currentUserId !== marker.userId) {
          lastSyncedTokenTs = 0;
          sessionEpoch += 1;
          useAuthStore.getState().clearSession();
          void refreshSession();
        }
      }
    } catch {
      // Ignore malformed storage entries
    }
  });
}

export function broadcastSession(accessToken: string, user: AdminUser): void {
  sessionEpoch += 1;
  const ts = nextBroadcastTs();
  lastSyncedTokenTs = ts;
  writeSyncMarker({ type: "session", ts, tabId: TAB_ID, userId: user.id });
  authChannel?.postMessage({
    type: "session",
    accessToken,
    user,
    ts,
    tabId: TAB_ID,
  } satisfies AuthBroadcastMessage);
}

export function broadcastLogout(): void {
  sessionEpoch += 1;
  const ts = nextBroadcastTs();
  lastSyncedTokenTs = 0;
  writeSyncMarker({ type: "logout", ts, tabId: TAB_ID });
  authChannel?.postMessage({
    type: "logout",
    ts,
    tabId: TAB_ID,
  } satisfies AuthBroadcastMessage);
}

const delay = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

async function withFallbackStorageLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof localStorage === "undefined") {
    return fn();
  }
  const owner = `${TAB_ID}:${Date.now()}:${Math.random().toString(36).slice(2, 8)}`;
  const leaseMs = 8_000;
  const deadline = Date.now() + 10_000;
  let acquired = false;

  while (Date.now() < deadline) {
    try {
      const raw = localStorage.getItem(AUTH_FALLBACK_LOCK_KEY);
      const parsed = raw
        ? (JSON.parse(raw) as { owner?: string; expiresAt?: number })
        : null;
      const now = Date.now();
      if (!parsed || !parsed.expiresAt || parsed.expiresAt <= now) {
        localStorage.setItem(
          AUTH_FALLBACK_LOCK_KEY,
          JSON.stringify({ owner, expiresAt: now + leaseMs }),
        );
        // Short verification delay to detect simultaneous writers without Web Locks.
        await delay(15);
        const verify = localStorage.getItem(AUTH_FALLBACK_LOCK_KEY);
        if (verify && (JSON.parse(verify) as { owner?: string }).owner === owner) {
          acquired = true;
          break;
        }
      }
    } catch {
      // Storage unavailable (e.g. private browsing quota); fall through cleanly.
      break;
    }
    await delay(25 + Math.floor(Math.random() * 25));
  }

  // Periodically renew the lease while the lock is held so slow networks (>8s) never drop mutual exclusion.
  const renewTimer =
    acquired && typeof window !== "undefined"
      ? window.setInterval(() => {
          try {
            const cur = localStorage.getItem(AUTH_FALLBACK_LOCK_KEY);
            if (cur && (JSON.parse(cur) as { owner?: string }).owner === owner) {
              localStorage.setItem(
                AUTH_FALLBACK_LOCK_KEY,
                JSON.stringify({ owner, expiresAt: Date.now() + leaseMs }),
              );
            }
          } catch {
            // Ignore storage errors during renewal
          }
        }, 2_000)
      : null;

  try {
    return await fn();
  } finally {
    if (renewTimer !== null && typeof window !== "undefined") {
      window.clearInterval(renewTimer);
    }
    if (acquired) {
      try {
        const cur = localStorage.getItem(AUTH_FALLBACK_LOCK_KEY);
        if (cur && (JSON.parse(cur) as { owner?: string }).owner === owner) {
          localStorage.removeItem(AUTH_FALLBACK_LOCK_KEY);
        }
      } catch {
        // Ignore cleanup errors
      }
    }
  }
}

/**
 * Serializes ALL auth-cookie-mutating operations (`login`, `logout`, `refresh`) across
 * same-origin tabs so late HTTP `Set-Cookie` responses can never overwrite a newer principal.
 */
async function withAuthSessionLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof navigator !== "undefined" && navigator.locks?.request) {
    return navigator.locks.request(AUTH_LOCK_NAME, fn);
  }
  return withFallbackStorageLock(fn);
}

let inflightRefresh: Promise<string | null> | null = null;

async function executeRefreshLocked(
  priorToken: string | null,
  epochBeforeLock: number,
  markerBeforeLock: SessionSyncMarker | null,
): Promise<string | null> {
  // Check synchronous localStorage marker in case another tab completed login/logout/refresh
  // just before releasing the lock and its BroadcastChannel message is still queued.
  const latestMarker = readSyncMarker();
  const markerChanged =
    latestMarker !== null &&
    (markerBeforeLock === null ||
      latestMarker.ts !== markerBeforeLock.ts ||
      latestMarker.tabId !== markerBeforeLock.tabId);

  if (markerChanged && latestMarker.tabId !== TAB_ID) {
    if (latestMarker.type === "logout") {
      if (
        isNewerOrder(
          latestMarker.ts,
          latestMarker.tabId,
          lastBroadcastTs,
          lastBroadcastTabId,
        )
      ) {
        lastBroadcastTs = latestMarker.ts;
        lastBroadcastTabId = latestMarker.tabId;
        lastSyncedTokenTs = 0;
        sessionEpoch += 1;
        useAuthStore.getState().clearSession();
      }
      return null;
    }
    // Another tab just completed login or refresh; give BroadcastChannel a brief turn to deliver.
    if (sessionEpoch === epochBeforeLock && authChannel) {
      await delay(30);
    }
  }

  // If another tab or local login/logout already advanced sessionEpoch while we waited,
  // adopt current state without double-spending the rotated HttpOnly refresh cookie.
  if (sessionEpoch !== epochBeforeLock) {
    return useAuthStore.getState().accessToken;
  }
  const current = useAuthStore.getState();
  if (
    current.accessToken &&
    current.accessToken !== priorToken &&
    Date.now() - lastSyncedTokenTs < 10_000
  ) {
    return current.accessToken;
  }

  const epochAtFetch = sessionEpoch;
  try {
    const resp = await fetch("/admin/api/auth/refresh", {
      method: "POST",
      credentials: "include",
    });
    // Discard stale refresh result if login/logout/broadcast occurred while in flight.
    if (sessionEpoch !== epochAtFetch) {
      return useAuthStore.getState().accessToken;
    }
    if (!resp.ok) {
      useAuthStore.getState().clearSession();
      broadcastLogout();
      return null;
    }
    const data = (await resp.json()) as AdminLoginResult;
    if (sessionEpoch !== epochAtFetch) {
      return useAuthStore.getState().accessToken;
    }
    if (data.kind === "authenticated") {
      useAuthStore.getState().setSession(data.access_token, data.user);
      broadcastSession(data.access_token, data.user);
      return data.access_token;
    }
    useAuthStore.getState().clearSession();
    broadcastLogout();
    return null;
  } catch {
    if (sessionEpoch === epochAtFetch) {
      useAuthStore.getState().setBootstrapped();
    }
    return null;
  }
}

export async function refreshSession(): Promise<string | null> {
  if (inflightRefresh) return inflightRefresh;
  const priorToken = useAuthStore.getState().accessToken;
  const epochBeforeLock = sessionEpoch;
  const markerBeforeLock = readSyncMarker();
  inflightRefresh = (async () => {
    try {
      return await withAuthSessionLock(() =>
        executeRefreshLocked(priorToken, epochBeforeLock, markerBeforeLock),
      );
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
  login: async (username: string, password: string) =>
    withAuthSessionLock(async () => {
      const res = await apiFetch<AdminLoginResult>(
        "/admin/api/auth/login",
        {
          method: "POST",
          body: JSON.stringify({ username, password }),
        },
        false,
      );
      if (res.kind === "authenticated") {
        useAuthStore.getState().setSession(res.access_token, res.user);
        broadcastSession(res.access_token, res.user);
      }
      return res;
    }),
  logout: async () =>
    withAuthSessionLock(async () => {
      const res = await apiFetch<{ ok: boolean }>(
        "/admin/api/auth/logout",
        { method: "POST" },
        false,
      );
      useAuthStore.getState().clearSession();
      broadcastLogout();
      return res;
    }),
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
