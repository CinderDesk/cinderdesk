import { type AdminUser, useAuthStore } from "../store/auth";
import type { PasswordPolicy } from "./passwordPolicy";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class AuthLockError extends ApiError {
  readonly retryable = true;
  readonly reason: "timeout" | "storage_unavailable" | "lease_lost";
  constructor(
    reason: "timeout" | "storage_unavailable" | "lease_lost",
    message: string,
  ) {
    super(503, message);
    this.name = "AuthLockError";
    this.reason = reason;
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
      kind: "password_change_required";
      challenge_token: string;
      expires_in: number;
      username: string;
      password_policy: PasswordPolicy;
    }
  | {
      kind: "mfa_required";
      challenge_token: string;
      expires_in?: number;
      username?: string;
    };

export interface TotpSetupResponse {
  setup_id: string;
  secret: string;
  otpauth_uri: string;
  expires_in: number;
}

export interface TotpConfirmResponse {
  access_token: string;
  expires_in: number;
  user: AdminUser;
  recovery_codes: string[];
}

export interface PublicOidcProvider {
  id: string;
  name: string;
}

export type OidcTokenEndpointAuthMethod =
  | "client_secret_basic"
  | "client_secret_post"
  | "none";

export interface OidcProviderItem {
  id: string;
  name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  token_endpoint_auth_method: OidcTokenEndpointAuthMethod | null;
  scopes: string | null;
  auto_register: boolean;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface UserIdentityItem {
  id: string;
  user_id: string;
  provider_id: string;
  provider_name: string;
  subject: string;
  email: string | null;
  created_at: string;
}

export type AdmissionPolicyMode =
  | "open"
  | "authenticated_only"
  | "strict_acl";

export type DefaultDeviceStatus = "approved" | "pending";

export type StunMode = "builtin" | "disabled" | "custom";

export interface AdminSessionPolicy {
  idle_timeout_minutes: number;
  max_session_hours: number;
  persistent_cookie: boolean;
}

export interface ClientUpdatePolicy {
  enabled: boolean;
  target_version: string;
  mirror_base_url: string;
  software_update_url: string;
  min_client_version: string;
  auto_sync_target_version: boolean;
  auto_align_min_client_version: boolean;
  sync_interval_minutes: number;
}

export interface ClientMirrorSyncState {
  mirror_base_url: string;
  latest_version: string | null;
  asset_count: number;
  last_synced_at: string | null;
  last_error: string | null;
}

export interface ClientReleaseRuntimeStatus {
  effective_target_version: string | null;
  effective_min_client_version: string | null;
  effective_software_update_url: string | null;
  effective_download_url: string | null;
  auto_sync_target_version: boolean;
  auto_align_min_client_version: boolean;
  sync_interval_minutes: number;
  mirror_sync: ClientMirrorSyncState;
}

export interface ClientReleaseAsset {
  filename: string;
  platform: string;
  arch: string;
  format: string;
  size: number;
  sha256: string;
  url: string;
}

export interface ClientReleaseManifest {
  version: string;
  tag: string;
  published_at: string;
  synced_at: string;
  release_notes_url: string;
  base_url: string;
  sha256sums_url: string;
  assets: ClientReleaseAsset[];
}

export interface PublicClientReleasesResponse {
  enabled: boolean;
  target_version: string;
  min_client_version: string;
  mirror_base_url: string;
  effective_software_update_url: string | null;
  server: {
    id_server: string | null;
    relay_server: string | null;
    api_server: string | null;
  };
  manifest: ClientReleaseManifest | null;
  manifest_error: string | null;
}

export interface ProbeClientReleaseMirrorResponse {
  probe_url: string;
  manifest: ClientReleaseManifest;
}

export interface AdminSettingsResponse {
  "auth.password_policy": PasswordPolicy;
  "auth.session_policy"?: AdminSessionPolicy;
  "admission.policy_mode": AdmissionPolicyMode;
  "admission.default_device_status": DefaultDeviceStatus;
  "audit.retention_days": number | null;
  "stun.mode": StunMode;
  "stun.ice_servers": string[];
  "client.update_policy"?: ClientUpdatePolicy;
}

export interface KickSessionResponse {
  kicked: boolean;
  audit_recorded: boolean;
  session_id: string;
}

export interface ResetPasswordResponse {
  user: AdminUser;
  temporary_password: string | null;
}

export type ClientHealthStatus =
  | "healthy"
  | "incomplete_config"
  | "unsupported_version"
  | "key_or_protocol_error";

export interface AdminDevice {
  id: string;
  peer_id: string;
  binding_version: number;
  alias: string | null;
  ab_alias?: string | null;
  hostname: string | null;
  os_username: string | null;
  platform: string | null;
  os: string | null;
  cpu: string | null;
  memory: string | null;
  client_version: string | null;
  observed_client_version?: string | null;
  client_health?: ClientHealthStatus;
  client_health_code?: string | null;
  client_health_min_version?: string | null;
  last_diagnostic_error_at?: string | null;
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
  effective_permission?: "ro" | "rw" | "full";
}

export interface UserGroupItem {
  id: string;
  name: string;
  note: string | null;
  member_count: number;
  created_at: string;
  updated_at: string;
}

export interface UserGroupMemberItem {
  user_id: string;
  username: string;
  display_name: string | null;
  role: string;
  is_active: boolean;
}

export interface DeviceGroupItem {
  id: string;
  name: string;
  note: string | null;
  device_count: number;
  acl_count: number;
  created_at: string;
  updated_at: string;
}

export interface DeviceGroupAclItem {
  id: string;
  device_group_id: string;
  principal_type: "user" | "user_group";
  principal_id: string;
  principal_name: string | null;
  permission: "ro" | "rw" | "full";
}

export interface SharedAbSummaryItem {
  guid: string;
  name: string;
  owner_user_id: string | null;
  owner_username: string | null;
  note: string | null;
  rule: number;
  is_owner: boolean;
  can_manage_rules: boolean;
  peer_count: number;
  created_at: string;
  updated_at: string;
}

export interface SharedAbDetailResponse extends PersonalAbResponse {
  book: SharedAbSummaryItem;
}

export interface SharedAbRuleItem {
  id: string;
  ab_id: string;
  principal_type: "user" | "user_group" | "everyone";
  principal_id: string | null;
  principal_name: string | null;
  rule: number;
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
  active_relay_bytes_tx?: number;
  active_relay_bytes_rx?: number;
  users_total: number | null;
  boot_id: string;
  snapshot_seq: number;
  server_version?: string;
  uptime_secs?: number;
  storage_engine?: string | null;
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
  stun_mode?: "builtin" | "disabled" | "custom";
  stun_servers?: string[];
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
  device_status?: "approved" | "pending" | "blocked" | null;
  client_health?: ClientHealthStatus | null;
  client_health_min_version?: string | null;
  observed_client_version?: string | null;
  device_hostname?: string | null;
  device_platform?: string | null;
  can_connect_browser?: boolean;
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
  session_correlation_id?: string | null;
  actor_user_id?: string | null;
}

export interface AuditCursor {
  time_us: number;
  id: string;
}

export interface AuditPageResponse<T> {
  total: number;
  data: T[];
  next_cursor: AuditCursor | null;
}

export interface ConnectionAuditItem {
  id: string;
  conn_id: string | null;
  session_id: string | null;
  source: string;
  conn_type: number | null;
  action: string | null;
  source_peer_id: string | null;
  source_hostname?: string | null;
  source_name: string | null;
  source_ip: string | null;
  target_peer_id: string;
  target_hostname?: string | null;
  target_platform?: string | null;
  actor_user_id?: string | null;
  actor_display?: string | null;
  webclient_correlation_id?: string | null;
  relay_mode: string | null;
  observed_signaling?: string | null;
  bytes_tx: number | null;
  bytes_rx: number | null;
  opened_at: string;
  closed_at: string | null;
  duration_ms: number | null;
}

export interface FileAuditItem {
  id: string;
  conn_id: string | null;
  source_peer_id: string | null;
  source_ip: string | null;
  target_peer_id: string;
  actor_user_id?: string | null;
  actor_display?: string | null;
  direction: number;
  is_file: boolean;
  path: string;
  created_at: string;
}

export interface SecurityAuditItem {
  id: string;
  event_type: string;
  actor_user_id: string | null;
  actor_username: string | null;
  actor_display?: string | null;
  actor_ip: string | null;
  target_type: string | null;
  target_id: string | null;
  metadata_json?: unknown;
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
let desiredSyncEpoch = 0;
let desiredSyncUserId: string | null = null;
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

let syncRecoveryTimer: ReturnType<typeof setTimeout> | null = null;
let syncRecoveryBaseDelayMs = 250;
let syncRecoveryAttempt = 0;

function clearPendingSyncRecovery(): void {
  desiredSyncEpoch = 0;
  desiredSyncUserId = null;
  syncRecoveryAttempt = 0;
  if (syncRecoveryTimer !== null) {
    clearTimeout(syncRecoveryTimer);
    syncRecoveryTimer = null;
  }
}

function schedulePendingSyncRecovery(): void {
  if (desiredSyncEpoch <= 0 || syncRecoveryTimer !== null) return;
  const delayMs = Math.min(
    5_000,
    syncRecoveryBaseDelayMs * Math.pow(2, Math.min(syncRecoveryAttempt, 4)),
  );
  syncRecoveryAttempt += 1;
  syncRecoveryTimer = setTimeout(() => {
    syncRecoveryTimer = null;
    if (desiredSyncEpoch > 0 && !inflightRefresh) {
      void refreshSession();
    }
  }, delayMs);
}

/** #5: Safely access `localStorage` inside try/catch so environments whose getter throws
 * `SecurityError` (e.g. sandboxed iframes, strict privacy policies) never hang startup. */
function getLocalStorage(): Storage | null {
  try {
    const g = globalThis as { localStorage?: Storage };
    if (typeof g.localStorage === "undefined") return null;
    return g.localStorage;
  } catch {
    return null;
  }
}

function readSyncMarker(): SessionSyncMarker | null {
  try {
    const storage = getLocalStorage();
    if (!storage) return null;
    const raw = storage.getItem(AUTH_SYNC_MARKER_KEY);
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
    const storage = getLocalStorage();
    if (!storage) return;
    storage.setItem(AUTH_SYNC_MARKER_KEY, JSON.stringify(marker));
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
    clearPendingSyncRecovery();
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
        clearPendingSyncRecovery();
        useAuthStore.getState().clearSession();
      } else if (marker.type === "session" && !authChannel) {
        // R04: Without BroadcastChannel, clear any superseded principal immediately,
        // record the target desiredSyncEpoch/userId so any already-queued or in-flight
        // refresh converges to this newer principal under the same session mutex.
        const currentUserId = useAuthStore.getState().user?.id;
        if (marker.userId && currentUserId !== marker.userId) {
          lastSyncedTokenTs = 0;
          sessionEpoch += 1;
          desiredSyncEpoch = sessionEpoch;
          desiredSyncUserId = marker.userId;
          syncRecoveryAttempt = 0;
          useAuthStore.getState().clearSession();
          void refreshSession();
        }
      }
    } catch {
      // Ignore malformed storage entries
    }
  });

  // #6: If a BroadcastChannel-less cross-tab sync previously timed out or hit a transient
  // failure, resume convergence automatically when the tab regains focus, visibility, or network.
  const triggerPendingSyncRecovery = () => {
    if (desiredSyncEpoch > 0 && !inflightRefresh) {
      void refreshSession();
    }
  };
  window.addEventListener("focus", triggerPendingSyncRecovery);
  window.addEventListener("online", triggerPendingSyncRecovery);
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        triggerPendingSyncRecovery();
      }
    });
  }
}

export function broadcastSession(accessToken: string, user: AdminUser): void {
  sessionEpoch += 1;
  clearPendingSyncRecovery();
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
  clearPendingSyncRecovery();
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

let inTabAuthLockTail: Promise<void> = Promise.resolve();

async function withInTabAuthLock<T>(fn: () => Promise<T>): Promise<T> {
  const prev = inTabAuthLockTail;
  let release!: () => void;
  inTabAuthLockTail = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

let fallbackLockLeaseMs = 8_000;
let fallbackLockRenewMs = 2_000;
let fallbackLockWaitBudgetMs = 60_000;

/** @internal Test seam for deterministic fallback-lock timing verification without multi-second sleeps. */
export function __setFallbackLockTimingsForTests(opts: {
  leaseMs?: number;
  renewMs?: number;
  waitBudgetMs?: number;
  syncRecoveryBaseDelayMs?: number;
}): void {
  if (typeof opts.leaseMs === "number") fallbackLockLeaseMs = opts.leaseMs;
  if (typeof opts.renewMs === "number") fallbackLockRenewMs = opts.renewMs;
  if (typeof opts.waitBudgetMs === "number") {
    fallbackLockWaitBudgetMs = opts.waitBudgetMs;
  }
  if (typeof opts.syncRecoveryBaseDelayMs === "number") {
    syncRecoveryBaseDelayMs = opts.syncRecoveryBaseDelayMs;
  }
}

interface AuthLockContext {
  signal: AbortSignal;
  assertLease: () => void;
}

/**
 * R03 / #4 / #5: Fail-closed cross-tab fallback lock using localStorage leases when Web Locks
 * are unavailable. Cookie-mutating operations NEVER execute outside the acquired lock branch:
 * - Accessing `localStorage` itself is guarded inside `getLocalStorage()` (#5).
 * - While another live tab renews its lease, waiters keep queuing up to the wait budget.
 * - If lease renewal fails or another tab supersedes the lease after a pause (#4), `signal`
 *   aborts immediately and `assertLease()` rejects with retryable `AuthLockError("lease_lost")`.
 * - If the lock cannot be acquired (wait ceiling or storage unavailable/quota error), throws
 *   a retryable `AuthLockError` without mutating session cookies.
 */
async function withFallbackStorageLock<T>(
  fn: (ctx: AuthLockContext) => Promise<T>,
): Promise<T> {
  const storage = getLocalStorage();
  if (!storage) {
    throw new AuthLockError(
      "storage_unavailable",
      "Browser storage is unavailable to coordinate session cookies safely; enable storage or use HTTPS.",
    );
  }
  const owner = `${TAB_ID}:${Date.now()}:${Math.random().toString(36).slice(2, 8)}`;
  const deadline = Date.now() + fallbackLockWaitBudgetMs;
  let acquired = false;

  while (Date.now() < deadline) {
    let raw: string | null;
    try {
      raw = storage.getItem(AUTH_FALLBACK_LOCK_KEY);
    } catch {
      throw new AuthLockError(
        "storage_unavailable",
        "Browser storage is unavailable to coordinate session cookies safely; enable storage or use HTTPS.",
      );
    }

    let parsed: { owner?: string; expiresAt?: number } | null = null;
    if (raw) {
      try {
        parsed = JSON.parse(raw) as { owner?: string; expiresAt?: number };
      } catch {
        parsed = null;
      }
    }

    const now = Date.now();
    if (!parsed || !parsed.expiresAt || parsed.expiresAt <= now) {
      try {
        storage.setItem(
          AUTH_FALLBACK_LOCK_KEY,
          JSON.stringify({ owner, expiresAt: now + fallbackLockLeaseMs }),
        );
      } catch {
        throw new AuthLockError(
          "storage_unavailable",
          "Browser storage rejected session lock write; enable storage or free quota and retry.",
        );
      }
      // Short verification delay to detect simultaneous writers without Web Locks.
      await delay(15);
      let verify: string | null;
      try {
        verify = storage.getItem(AUTH_FALLBACK_LOCK_KEY);
      } catch {
        throw new AuthLockError(
          "storage_unavailable",
          "Browser storage became unavailable while verifying session lock.",
        );
      }
      try {
        if (verify && (JSON.parse(verify) as { owner?: string }).owner === owner) {
          acquired = true;
          break;
        }
      } catch {
        // Another writer corrupted or replaced the entry; keep waiting
      }
    }
    await delay(25 + Math.floor(Math.random() * 25));
  }

  if (!acquired) {
    throw new AuthLockError(
      "timeout",
      "Another tab is still updating the session; please retry.",
    );
  }

  const leaseAbort = new AbortController();
  let leaseLost = false;

  const verifyLeaseOwned = (): boolean => {
    try {
      const cur = storage.getItem(AUTH_FALLBACK_LOCK_KEY);
      if (!cur) return false;
      const parsed = JSON.parse(cur) as { owner?: string; expiresAt?: number };
      return (
        parsed.owner === owner &&
        typeof parsed.expiresAt === "number" &&
        parsed.expiresAt > Date.now()
      );
    } catch {
      return false;
    }
  };

  const markLeaseLost = () => {
    if (!leaseLost) {
      leaseLost = true;
      leaseAbort.abort();
    }
  };

  const assertLease = () => {
    if (leaseLost || !verifyLeaseOwned()) {
      markLeaseLost();
      throw new AuthLockError(
        "lease_lost",
        "Session coordination lease was lost before completing cookie operation; please retry.",
      );
    }
  };

  // Periodically renew the lease while the lock is held so slow networks never drop mutual
  // exclusion; if renewal fails or another tab took over after a pause, abort in-flight work.
  const renewTimer =
    typeof setInterval === "function"
      ? setInterval(() => {
          if (leaseLost) return;
          try {
            if (!verifyLeaseOwned()) {
              markLeaseLost();
              return;
            }
            storage.setItem(
              AUTH_FALLBACK_LOCK_KEY,
              JSON.stringify({
                owner,
                expiresAt: Date.now() + fallbackLockLeaseMs,
              }),
            );
          } catch {
            markLeaseLost();
          }
        }, fallbackLockRenewMs)
      : null;

  try {
    return await fn({ signal: leaseAbort.signal, assertLease });
  } finally {
    if (renewTimer !== null && typeof clearInterval === "function") {
      clearInterval(renewTimer);
    }
    try {
      const cur = storage.getItem(AUTH_FALLBACK_LOCK_KEY);
      if (cur && (JSON.parse(cur) as { owner?: string }).owner === owner) {
        storage.removeItem(AUTH_FALLBACK_LOCK_KEY);
      }
    } catch {
      // Ignore cleanup errors
    }
  }
}

/**
 * Serializes ALL auth-cookie-mutating operations (`login`, `logout`, `refresh`) across
 * same-origin tabs (and strictly FIFO within the current tab) so late HTTP `Set-Cookie`
 * responses can never overwrite a newer principal.
 */
async function withAuthSessionLock<T>(
  fn: (ctx: AuthLockContext) => Promise<T>,
): Promise<T> {
  return withInTabAuthLock(async () => {
    if (typeof navigator !== "undefined" && navigator.locks?.request) {
      const controller = new AbortController();
      return navigator.locks.request(AUTH_LOCK_NAME, () =>
        fn({ signal: controller.signal, assertLease: () => {} }),
      );
    }
    return withFallbackStorageLock(fn);
  });
}

let inflightRefresh: Promise<string | null> | null = null;

async function executeRefreshLocked(
  priorToken: string | null,
  epochBeforeLock: number,
  markerBeforeLock: SessionSyncMarker | null,
  lockCtx: AuthLockContext,
): Promise<string | null> {
  // Check synchronous localStorage marker in case another tab completed login/logout/refresh
  // just before releasing the lock and its BroadcastChannel/storage event is still queued.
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
        clearPendingSyncRecovery();
        useAuthStore.getState().clearSession();
      }
      return null;
    }
    if (authChannel) {
      // Another tab just completed login or refresh; give BroadcastChannel a brief turn to deliver.
      if (sessionEpoch === epochBeforeLock) {
        await delay(30);
      }
    } else if (
      latestMarker.userId &&
      useAuthStore.getState().user?.id !== latestMarker.userId
    ) {
      // Without BroadcastChannel, immediately clear superseded local state and proceed to
      // refresh via the shared HttpOnly cookie so we adopt the new principal in one pass.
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
      }
      lastSyncedTokenTs = 0;
      useAuthStore.getState().clearSession();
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

  // #4: Re-verify fallback lock lease immediately before mutating the rotating refresh cookie.
  lockCtx.assertLease();

  const epochAtFetch = sessionEpoch;
  try {
    const resp = await fetch("/admin/api/auth/refresh", {
      method: "POST",
      credentials: "include",
      headers: { "X-Cinder-Csrf": "1" },
      signal: lockCtx.signal,
    });
    // #4: Re-verify lease ownership synchronously right after fetch resolves (even if the
    // response arrived before `renewTimer` ticked) so a superseded tab never commits/broadcasts.
    lockCtx.assertLease();
    // Discard stale refresh result if login/logout/broadcast occurred while in flight.
    if (sessionEpoch !== epochAtFetch) {
      return useAuthStore.getState().accessToken;
    }
    if (!resp.ok) {
      if (resp.status === 401) {
        useAuthStore.getState().clearSession();
        broadcastLogout();
      } else {
        // S2: Non-401 errors (including 403 transport/proxy policy rejections and 502/503/504/429
        // transient failures) must NEVER broadcast logout and evict other healthy signed-in tabs.
        useAuthStore.getState().setBootstrapped();
      }
      return null;
    }
    const data = (await resp.json()) as AdminLoginResult;
    // #4: Synchronous lease re-check immediately before committing session & broadcasting.
    lockCtx.assertLease();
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
  } catch (err) {
    if (err instanceof AuthLockError) {
      throw err;
    }
    if (lockCtx.signal.aborted) {
      throw new AuthLockError(
        "lease_lost",
        "Session coordination lease was lost during refresh; please retry.",
      );
    }
    if (sessionEpoch === epochAtFetch) {
      useAuthStore.getState().setBootstrapped();
    }
    return null;
  }
}

export async function refreshSession(): Promise<string | null> {
  if (inflightRefresh) return inflightRefresh;
  inflightRefresh = (async () => {
    try {
      // R04: Loop inside the single inflightRefresh promise whenever a newer cross-tab
      // session sync (`desiredSyncEpoch`) arrived while an earlier refresh was queued or
      // in flight, so the old promise can never swallow a BroadcastChannel-less account switch.
      for (let attempt = 0; attempt < 5; attempt++) {
        const priorToken = useAuthStore.getState().accessToken;
        const epochBeforeLock = sessionEpoch;
        const markerBeforeLock = readSyncMarker();
        const targetEpoch = desiredSyncEpoch;
        let token: string | null;
        try {
          token = await withAuthSessionLock((lockCtx) =>
            executeRefreshLocked(
              priorToken,
              epochBeforeLock,
              markerBeforeLock,
              lockCtx,
            ),
          );
        } catch (err) {
          if (err instanceof AuthLockError) {
            // R03 / #4 / #6: Fail-closed lock acquisition or lease-loss failure — never mutate
            // cookies or broadcast logout; if a cross-tab sync target is pending, schedule recovery.
            useAuthStore.getState().setBootstrapped();
            if (desiredSyncEpoch > 0) {
              schedulePendingSyncRecovery();
            }
            return null;
          }
          throw err;
        }

        const latestUserId = useAuthStore.getState().user?.id ?? null;
        const needsFollowup =
          desiredSyncEpoch > 0 &&
          (desiredSyncEpoch > targetEpoch ||
            (desiredSyncEpoch >= epochBeforeLock &&
              (!token ||
                (desiredSyncUserId !== null &&
                  latestUserId !== desiredSyncUserId))));
        if (!needsFollowup) {
          if (desiredSyncEpoch <= epochBeforeLock) {
            clearPendingSyncRecovery();
          }
          return token;
        }
      }
      // #6: Still unconverged after 5 immediate attempts — retain target and schedule recovery.
      if (desiredSyncEpoch > 0) {
        schedulePendingSyncRecovery();
      }
      return useAuthStore.getState().accessToken;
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

export interface WebClientSessionResponse {
  session_correlation_id: string;
  ws_signal_path: string;
  ws_relay_path: string;
  ws_signal_ticket: string;
  ws_relay_ticket: string;
  relay_auth_token: string;
  server_public_key: string;
  target_peer_id: string;
  target_public_key: string;
  target_hostname: string | null;
  target_platform: string | null;
  target_online: boolean;
  webrtc_enabled?: boolean;
  ice_servers?: RTCIceServer[];
  has_saved_password?: boolean;
  saved_password?: string | null;
  ticket_expires_in_secs: number;
  token_expires_in_secs: number;
}

export const adminApi = {
  login: async (username: string, password: string) =>
    withAuthSessionLock(async (lockCtx) => {
      lockCtx.assertLease();
      const res = await apiFetch<AdminLoginResult>(
        "/admin/api/auth/login",
        {
          method: "POST",
          body: JSON.stringify({ username, password }),
          signal: lockCtx.signal,
        },
        false,
      );
      lockCtx.assertLease();
      if (res.kind === "authenticated") {
        useAuthStore.getState().setSession(res.access_token, res.user);
        broadcastSession(res.access_token, res.user);
      }
      return res;
    }),
  completePasswordChange: async (challengeToken: string, newPassword: string) =>
    withAuthSessionLock(async (lockCtx) => {
      lockCtx.assertLease();
      const res = await apiFetch<AdminLoginResult>(
        "/admin/api/auth/complete-password-change",
        {
          method: "POST",
          body: JSON.stringify({
            challenge_token: challengeToken,
            new_password: newPassword,
          }),
          signal: lockCtx.signal,
        },
        false,
      );
      lockCtx.assertLease();
      if (res.kind === "authenticated") {
        useAuthStore.getState().setSession(res.access_token, res.user);
        broadcastSession(res.access_token, res.user);
      }
      return res;
    }),
  verifyMfa: async (challengeToken: string, code: string) =>
    withAuthSessionLock(async (lockCtx) => {
      lockCtx.assertLease();
      const res = await apiFetch<AdminLoginResult>(
        "/admin/api/auth/mfa/verify",
        {
          method: "POST",
          body: JSON.stringify({
            challenge_token: challengeToken,
            code,
          }),
          signal: lockCtx.signal,
        },
        false,
      );
      lockCtx.assertLease();
      if (res.kind === "authenticated") {
        useAuthStore.getState().setSession(res.access_token, res.user);
        broadcastSession(res.access_token, res.user);
      }
      return res;
    }),
  setupTotp: () =>
    apiFetch<TotpSetupResponse>("/admin/api/auth/totp/setup", {
      method: "POST",
    }),
  confirmTotp: async (setupId: string, code: string) => {
    const originUserId = useAuthStore.getState().user?.id ?? null;
    const attemptLocked = () =>
      withAuthSessionLock(async (lockCtx) => {
        lockCtx.assertLease();
        const res = await apiFetch<TotpConfirmResponse>(
          "/admin/api/auth/totp/confirm",
          {
            method: "POST",
            body: JSON.stringify({ setup_id: setupId, code }),
            signal: lockCtx.signal,
          },
          false,
        );
        lockCtx.assertLease();
        useAuthStore.getState().setSession(res.access_token, res.user);
        broadcastSession(res.access_token, res.user);
        return res;
      });
    try {
      return await attemptLocked();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        const refreshed = await refreshSession();
        if (refreshed) {
          const nextUserId = useAuthStore.getState().user?.id ?? null;
          if (originUserId !== null && nextUserId !== originUserId) {
            throw new ApiError(401, "Session identity changed; 2FA enrollment aborted");
          }
          return await attemptLocked();
        }
      }
      throw err;
    }
  },
  disableTotp: async (currentPassword: string, code: string) => {
    const originUserId = useAuthStore.getState().user?.id ?? null;
    const attemptLocked = () =>
      withAuthSessionLock(async (lockCtx) => {
        lockCtx.assertLease();
        const res = await apiFetch<AdminLoginResult>(
          "/admin/api/auth/totp/disable",
          {
            method: "POST",
            body: JSON.stringify({ current_password: currentPassword, code }),
            signal: lockCtx.signal,
          },
          false,
        );
        lockCtx.assertLease();
        if (res.kind === "authenticated") {
          useAuthStore.getState().setSession(res.access_token, res.user);
          broadcastSession(res.access_token, res.user);
        }
        return res;
      });
    try {
      return await attemptLocked();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        const refreshed = await refreshSession();
        if (refreshed) {
          const nextUserId = useAuthStore.getState().user?.id ?? null;
          if (originUserId !== null && nextUserId !== originUserId) {
            throw new ApiError(401, "Session identity changed; 2FA disable aborted");
          }
          return await attemptLocked();
        }
      }
      throw err;
    }
  },
  resetUser2fa: (id: string) =>
    apiFetch<{ user: AdminUser }>(
      `/admin/api/users/${encodeURIComponent(id)}/reset-2fa`,
      { method: "POST" },
    ),
  listPublicOidcProviders: () =>
    apiFetch<{ providers: PublicOidcProvider[] }>(
      "/admin/api/auth/oidc/providers",
      {},
      false,
    ),
  startOidcLogin: (providerId: string) =>
    apiFetch<{ authorization_url: string }>(
      "/admin/api/auth/oidc/start",
      {
        method: "POST",
        body: JSON.stringify({ provider_id: providerId }),
      },
      false,
    ),
  listIdentities: () =>
    apiFetch<{ identities: UserIdentityItem[] }>("/admin/api/auth/identities"),
  startOidcLink: (providerId: string, currentPassword?: string) =>
    apiFetch<{ authorization_url: string }>(
      `/admin/api/auth/oidc/${encodeURIComponent(providerId)}/link`,
      {
        method: "POST",
        body: JSON.stringify(
          currentPassword !== undefined
            ? { current_password: currentPassword }
            : {},
        ),
      },
    ),
  unlinkIdentity: (identityId: string) =>
    apiFetch<{ unlinked: boolean }>(
      `/admin/api/auth/identities/${encodeURIComponent(identityId)}`,
      { method: "DELETE" },
    ),
  listOidcProviders: () =>
    apiFetch<{ providers: OidcProviderItem[] }>("/admin/api/oidc/providers"),
  createOidcProvider: (payload: {
    name: string;
    issuer_url: string;
    client_id: string;
    client_secret?: string;
    token_endpoint_auth_method?: OidcTokenEndpointAuthMethod | null;
    scopes?: string;
    auto_register?: boolean;
    is_enabled?: boolean;
  }) =>
    apiFetch<{ provider: OidcProviderItem }>("/admin/api/oidc/providers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateOidcProvider: (
    id: string,
    payload: {
      name?: string;
      client_id?: string;
      client_secret?: string;
      token_endpoint_auth_method?: OidcTokenEndpointAuthMethod | null;
      scopes?: string | null;
      auto_register?: boolean;
      is_enabled?: boolean;
    },
  ) =>
    apiFetch<{ provider: OidcProviderItem }>(
      `/admin/api/oidc/providers/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteOidcProvider: (id: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/oidc/providers/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  changePassword: async (currentPassword: string, newPassword: string) => {
    const originUserId = useAuthStore.getState().user?.id ?? null;
    const attemptLocked = () =>
      withAuthSessionLock(async (lockCtx) => {
        lockCtx.assertLease();
        const res = await apiFetch<AdminLoginResult>(
          "/admin/api/auth/change-password",
          {
            method: "POST",
            body: JSON.stringify({
              current_password: currentPassword,
              new_password: newPassword,
            }),
            signal: lockCtx.signal,
          },
          false,
        );
        lockCtx.assertLease();
        if (res.kind === "authenticated") {
          useAuthStore.getState().setSession(res.access_token, res.user);
          broadcastSession(res.access_token, res.user);
        }
        return res;
      });

    try {
      return await attemptLocked();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        const refreshed = await refreshSession();
        if (refreshed) {
          const nextUserId = useAuthStore.getState().user?.id ?? null;
          if (originUserId !== null && nextUserId !== originUserId) {
            throw new ApiError(
              401,
              "Session identity changed during refresh; password change aborted",
            );
          }
          return await attemptLocked();
        }
      }
      throw err;
    }
  },
  getAuthPasswordPolicy: () =>
    apiFetch<PasswordPolicy>("/admin/api/auth/password-policy"),
  getSettings: () => apiFetch<AdminSettingsResponse>("/admin/api/settings"),
  patchSettings: (patch: {
    "auth.password_policy"?: PasswordPolicy;
    "auth.session_policy"?: AdminSessionPolicy;
    "admission.policy_mode"?: AdmissionPolicyMode;
    "admission.default_device_status"?: DefaultDeviceStatus;
    "audit.retention_days"?: number;
    "stun.mode"?: StunMode;
    "stun.ice_servers"?: string[];
    "client.update_policy"?: ClientUpdatePolicy;
  }) =>
    apiFetch<AdminSettingsResponse>("/admin/api/settings", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  probeClientReleaseMirror: (mirrorBaseUrl: string, version = "") =>
    apiFetch<ProbeClientReleaseMirrorResponse>(
      "/admin/api/client-releases/probe",
      {
        method: "POST",
        body: JSON.stringify({
          mirror_base_url: mirrorBaseUrl,
          version,
        }),
      },
    ),
  getClientReleaseStatus: () =>
    apiFetch<ClientReleaseRuntimeStatus>("/admin/api/client-releases/status"),
  syncClientReleaseMirror: () =>
    apiFetch<ClientReleaseRuntimeStatus>("/admin/api/client-releases/sync", {
      method: "POST",
    }),
  logout: async () =>
    withAuthSessionLock(async (lockCtx) => {
      lockCtx.assertLease();
      const res = await apiFetch<{ ok: boolean }>(
        "/admin/api/auth/logout",
        {
          method: "POST",
          headers: { "X-Cinder-Csrf": "1" },
          signal: lockCtx.signal,
        },
        false,
      );
      lockCtx.assertLease();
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
      device_group_id?: string | null;
      expected_device_id?: string;
      expected_binding_version?: number;
    },
  ) =>
    apiFetch<AdminDevice>(`/admin/api/devices/${encodeURIComponent(peerId)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  deleteDevice: (
    peerId: string,
    expected?: { deviceId?: string; bindingVersion?: number },
  ) => {
    const qs = new URLSearchParams();
    if (expected?.deviceId) qs.set("expected_device_id", expected.deviceId);
    if (typeof expected?.bindingVersion === "number") {
      qs.set("expected_binding_version", String(expected.bindingVersion));
    }
    const q = qs.toString();
    return apiFetch<{ deleted: boolean }>(
      `/admin/api/devices/${encodeURIComponent(peerId)}${q ? `?${q}` : ""}`,
      { method: "DELETE" },
    );
  },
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
    must_change_password?: boolean;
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
      must_change_password?: boolean;
      password?: string;
      note?: string | null;
    },
  ) =>
    apiFetch<AdminUser>(`/admin/api/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  resetUserPassword: (
    id: string,
    payload: {
      password?: string;
      generate_temporary?: boolean;
      must_change_password?: boolean;
    },
  ) =>
    apiFetch<ResetPasswordResponse>(
      `/admin/api/users/${encodeURIComponent(id)}/reset-password`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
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
  updatePersonalAbTag: (
    oldName: string,
    payload: { name?: string; color?: number },
  ) =>
    apiFetch<{ ok: boolean; tag: AbTagItem }>(
      `/admin/api/ab/personal/tags/${encodeURIComponent(oldName)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deletePersonalAbTag: (name: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/personal/tags/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    ),
  // User Groups & Device Groups + ACLs (P2-4)
  listUserGroups: () => apiFetch<Paged<UserGroupItem>>("/admin/api/user-groups"),
  createUserGroup: (payload: { name: string; note?: string }) =>
    apiFetch<UserGroupItem>("/admin/api/user-groups", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUserGroup: (
    id: string,
    payload: { name?: string; note?: string | null },
  ) =>
    apiFetch<UserGroupItem>(`/admin/api/user-groups/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteUserGroup: (id: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/user-groups/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  listUserGroupMembers: (id: string) =>
    apiFetch<Paged<UserGroupMemberItem>>(
      `/admin/api/user-groups/${encodeURIComponent(id)}/members`,
    ),
  addUserGroupMember: (groupId: string, userId: string) =>
    apiFetch<{ added: boolean }>(
      `/admin/api/user-groups/${encodeURIComponent(groupId)}/members`,
      {
        method: "POST",
        body: JSON.stringify({ user_id: userId }),
      },
    ),
  removeUserGroupMember: (groupId: string, userId: string) =>
    apiFetch<{ removed: boolean }>(
      `/admin/api/user-groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`,
      { method: "DELETE" },
    ),
  listDeviceGroups: () =>
    apiFetch<Paged<DeviceGroupItem>>("/admin/api/device-groups"),
  createDeviceGroup: (payload: { name: string; note?: string }) =>
    apiFetch<DeviceGroupItem>("/admin/api/device-groups", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateDeviceGroup: (
    id: string,
    payload: { name?: string; note?: string | null },
  ) =>
    apiFetch<DeviceGroupItem>(
      `/admin/api/device-groups/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteDeviceGroup: (id: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/device-groups/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  listDeviceGroupAcls: (id: string) =>
    apiFetch<Paged<DeviceGroupAclItem>>(
      `/admin/api/device-groups/${encodeURIComponent(id)}/acls`,
    ),
  upsertDeviceGroupAcl: (
    groupId: string,
    payload: {
      principal_type: "user" | "user_group";
      principal_id: string;
      permission: "ro" | "rw" | "full";
    },
  ) =>
    apiFetch<DeviceGroupAclItem>(
      `/admin/api/device-groups/${encodeURIComponent(groupId)}/acls`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    ),
  deleteDeviceGroupAcl: (groupId: string, aclId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/device-groups/${encodeURIComponent(groupId)}/acls/${encodeURIComponent(aclId)}`,
      { method: "DELETE" },
    ),
  // Shared Address Books (P2-4)
  listSharedAbs: () =>
    apiFetch<Paged<SharedAbSummaryItem>>("/admin/api/ab/shared"),
  createSharedAb: (payload: { name: string; note?: string }) =>
    apiFetch<SharedAbSummaryItem>("/admin/api/ab/shared", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getSharedAb: (guid: string, current = 1, pageSize = 200) => {
    const qs = new URLSearchParams({
      current: String(current),
      pageSize: String(pageSize),
    });
    return apiFetch<SharedAbDetailResponse>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}?${qs.toString()}`,
    );
  },
  updateSharedAb: (
    guid: string,
    payload: { name?: string; note?: string | null },
  ) =>
    apiFetch<SharedAbSummaryItem>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteSharedAb: (guid: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}`,
      { method: "DELETE" },
    ),
  addSharedAbPeer: (
    guid: string,
    payload: {
      peer_id: string;
      alias?: string;
      note?: string;
      password?: string;
      force_always_relay?: boolean;
      tags?: string[];
    },
  ) =>
    apiFetch<{ ok: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/peers`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  updateSharedAbPeer: (
    guid: string,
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
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/peers/${encodeURIComponent(peerId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteSharedAbPeer: (guid: string, peerId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/peers/${encodeURIComponent(peerId)}`,
      { method: "DELETE" },
    ),
  addSharedAbTag: (guid: string, name: string, color?: number) =>
    apiFetch<{ ok: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/tags`,
      {
        method: "POST",
        body: JSON.stringify({ name, color }),
      },
    ),
  updateSharedAbTag: (
    guid: string,
    oldName: string,
    payload: { name?: string; color?: number },
  ) =>
    apiFetch<{ ok: boolean; tag: AbTagItem }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/tags/${encodeURIComponent(oldName)}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      },
    ),
  deleteSharedAbTag: (guid: string, name: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/tags/${encodeURIComponent(name)}`,
      { method: "DELETE" },
    ),
  listSharedAbRules: (guid: string) =>
    apiFetch<Paged<SharedAbRuleItem>>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/rules`,
    ),
  upsertSharedAbRule: (
    guid: string,
    payload: {
      principal_type: "user" | "user_group" | "everyone";
      principal_id?: string | null;
      rule: number;
    },
  ) =>
    apiFetch<SharedAbRuleItem>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/rules`,
      {
        method: "PUT",
        body: JSON.stringify(payload),
      },
    ),
  deleteSharedAbRule: (guid: string, ruleId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/ab/shared/${encodeURIComponent(guid)}/rules/${encodeURIComponent(ruleId)}`,
      { method: "DELETE" },
    ),
  listSessions: () => apiFetch<Paged<ActiveSessionItem>>("/admin/api/sessions"),
  kickSession: (sessionId: string) =>
    apiFetch<KickSessionResponse>(
      `/admin/api/sessions/${encodeURIComponent(sessionId)}/kick`,
      { method: "POST" },
    ),
  listConnAudits: (peerId?: string, limit = 50) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (peerId) qs.set("peer_id", peerId);
    return apiFetch<AuditPageResponse<ConnectionAuditItem>>(
      `/admin/api/audits/connections?${qs.toString()}`,
    );
  },
  queryConnAudits: (params: {
    peer_id?: string;
    from?: string;
    to?: string;
    pageSize?: number;
    cursor?: AuditCursor | null;
  }) => {
    const qs = new URLSearchParams();
    if (params.peer_id) qs.set("peer_id", params.peer_id);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    if (params.pageSize) qs.set("pageSize", String(params.pageSize));
    if (params.cursor) {
      qs.set("cursor_time_us", String(params.cursor.time_us));
      qs.set("cursor_id", params.cursor.id);
    }
    return apiFetch<AuditPageResponse<ConnectionAuditItem>>(
      `/admin/api/audits/connections?${qs.toString()}`,
    );
  },
  queryFileAudits: (params: {
    peer_id?: string;
    from?: string;
    to?: string;
    pageSize?: number;
    cursor?: AuditCursor | null;
  }) => {
    const qs = new URLSearchParams();
    if (params.peer_id) qs.set("peer_id", params.peer_id);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    if (params.pageSize) qs.set("pageSize", String(params.pageSize));
    if (params.cursor) {
      qs.set("cursor_time_us", String(params.cursor.time_us));
      qs.set("cursor_id", params.cursor.id);
    }
    return apiFetch<AuditPageResponse<FileAuditItem>>(
      `/admin/api/audits/files?${qs.toString()}`,
    );
  },
  querySecurityAudits: (params: {
    event_type?: string;
    from?: string;
    to?: string;
    pageSize?: number;
    cursor?: AuditCursor | null;
  }) => {
    const qs = new URLSearchParams();
    if (params.event_type) qs.set("event_type", params.event_type);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    if (params.pageSize) qs.set("pageSize", String(params.pageSize));
    if (params.cursor) {
      qs.set("cursor_time_us", String(params.cursor.time_us));
      qs.set("cursor_id", params.cursor.id);
    }
    return apiFetch<AuditPageResponse<SecurityAuditItem>>(
      `/admin/api/audits/security?${qs.toString()}`,
    );
  },
  downloadAuditExport: async (
    kind: "connections" | "files" | "security",
    format: "csv" | "json",
    params: {
      peer_id?: string;
      event_type?: string;
      from?: string;
      to?: string;
    },
  ): Promise<{ blob: Blob; filename: string }> => {
    const qs = new URLSearchParams({ format });
    if (params.peer_id) qs.set("peer_id", params.peer_id);
    if (params.event_type) qs.set("event_type", params.event_type);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const url = `/admin/api/audits/${kind}/export?${qs.toString()}`;

    const originUserId = useAuthStore.getState().user?.id ?? null;

    const doFetch = async () => {
      const token = useAuthStore.getState().accessToken;
      const headers = new Headers();
      if (token) headers.set("Authorization", `Bearer ${token}`);
      return fetch(url, { method: "GET", headers, credentials: "include" });
    };

    let res = await doFetch();
    if (res.status === 401) {
      const ok = await refreshSession();
      if (ok) {
        // P1-22: Never retry an audit export under a DIFFERENT authenticated identity!
        const nextUserId = useAuthStore.getState().user?.id ?? null;
        if (originUserId !== null && nextUserId !== originUserId) {
          throw new ApiError(
            401,
            "Session identity changed during refresh; audit export aborted",
          );
        }
        res = await doFetch();
      }
    }
    if (!res.ok) {
      let message = res.statusText || `HTTP ${res.status}`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) message = body.error;
      } catch {
        // ignore
      }
      throw new ApiError(res.status, message);
    }
    const blob = await res.blob();
    return { blob, filename: `cinderdesk-${kind}.${format}` };
  },
  listSecurityAudits: (limit = 50) =>
    apiFetch<AuditPageResponse<SecurityAuditItem>>(
      `/admin/api/audits/security?limit=${limit}`,
    ),
  createWebClientSession: (targetPeerId: string) =>
    apiFetch<WebClientSessionResponse>("/admin/api/webclient/sessions", {
      method: "POST",
      body: JSON.stringify({ target_peer_id: targetPeerId }),
    }),
  saveWebClientCredential: (targetPeerId: string, password: string) =>
    apiFetch<{ saved: boolean }>(
      `/admin/api/webclient/credentials/${encodeURIComponent(targetPeerId)}`,
      {
        method: "PUT",
        body: JSON.stringify({ password }),
      },
    ),
  deleteWebClientCredential: (targetPeerId: string) =>
    apiFetch<{ deleted: boolean }>(
      `/admin/api/webclient/credentials/${encodeURIComponent(targetPeerId)}`,
      {
        method: "DELETE",
      },
    ),
};

export async function fetchPublicClientReleases(
  version?: string,
): Promise<PublicClientReleasesResponse> {
  const qs = version ? `?version=${encodeURIComponent(version)}` : "";
  const res = await fetch(`/api/client-releases${qs}`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    let message = res.statusText || `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // ignore
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as PublicClientReleasesResponse;
}
