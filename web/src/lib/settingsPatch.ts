import type {
  AdminSessionPolicy,
  AdmissionPolicyMode,
  ClientUpdatePolicy,
  DefaultDeviceStatus,
  StunMode,
} from "./api";
import type { PasswordPolicy } from "./passwordPolicy";

export const DEFAULT_ADMIN_SESSION_POLICY: AdminSessionPolicy = {
  idle_timeout_minutes: 480,
  max_session_hours: 24,
  persistent_cookie: false,
};

export const DEFAULT_CLIENT_UPDATE_POLICY: ClientUpdatePolicy = {
  enabled: false,
  target_version: "",
  mirror_base_url: "",
  software_update_url: "",
  min_client_version: "",
  auto_sync_target_version: false,
  auto_align_min_client_version: false,
  sync_interval_minutes: 10,
};

export type SettingKey =
  | "admission.policy_mode"
  | "admission.default_device_status"
  | "audit.retention_days"
  | "auth.password_policy"
  | "auth.session_policy"
  | "stun.mode"
  | "stun.ice_servers"
  | "client.update_policy";

export interface SettingsDraft {
  "admission.policy_mode": AdmissionPolicyMode;
  "admission.default_device_status": DefaultDeviceStatus;
  "audit.retention_days": number;
  "auth.password_policy": PasswordPolicy;
  "auth.session_policy": AdminSessionPolicy;
  "stun.mode": StunMode;
  "stun.ice_servers": string[];
  "client.update_policy": ClientUpdatePolicy;
}

export type SettingsPatchPayload = Partial<SettingsDraft>;

/**
 * Builds a minimal PATCH payload containing ONLY keys explicitly modified by the admin (F07),
 * preventing concurrent overwrites of unrelated settings or stale default resets.
 */
export function buildDirtySettingsPatch(
  draft: SettingsDraft,
  dirtyKeys: ReadonlySet<SettingKey>,
): SettingsPatchPayload {
  const patch: SettingsPatchPayload = {};
  if (dirtyKeys.has("admission.policy_mode")) {
    patch["admission.policy_mode"] = draft["admission.policy_mode"];
  }
  if (dirtyKeys.has("admission.default_device_status")) {
    patch["admission.default_device_status"] =
      draft["admission.default_device_status"];
  }
  if (dirtyKeys.has("audit.retention_days")) {
    patch["audit.retention_days"] = draft["audit.retention_days"];
  }
  if (dirtyKeys.has("auth.password_policy")) {
    patch["auth.password_policy"] = draft["auth.password_policy"];
  }
  if (dirtyKeys.has("auth.session_policy")) {
    patch["auth.session_policy"] = { ...draft["auth.session_policy"] };
  }
  if (dirtyKeys.has("stun.mode")) {
    patch["stun.mode"] = draft["stun.mode"];
  }
  if (dirtyKeys.has("stun.ice_servers")) {
    patch["stun.ice_servers"] = [...draft["stun.ice_servers"]];
  }
  if (dirtyKeys.has("client.update_policy")) {
    patch["client.update_policy"] = { ...draft["client.update_policy"] };
  }
  return patch;
}

/**
 * Merges fresh server settings into local form draft while preserving any locally dirty keys.
 */
export function mergeServerSettingsIntoDraft(
  server: SettingsDraft,
  current: SettingsDraft | null,
  dirtyKeys: ReadonlySet<SettingKey>,
): SettingsDraft {
  const serverStunMode = server["stun.mode"] ?? "builtin";
  const serverStunServers = server["stun.ice_servers"] ?? [];
  const serverSessionPolicy =
    server["auth.session_policy"] ?? DEFAULT_ADMIN_SESSION_POLICY;
  const serverClientUpdate =
    server["client.update_policy"] ?? DEFAULT_CLIENT_UPDATE_POLICY;
  if (!current || dirtyKeys.size === 0) {
    return {
      "admission.policy_mode": server["admission.policy_mode"],
      "admission.default_device_status":
        server["admission.default_device_status"],
      "audit.retention_days": server["audit.retention_days"],
      "auth.password_policy": { ...server["auth.password_policy"] },
      "auth.session_policy": { ...serverSessionPolicy },
      "stun.mode": serverStunMode,
      "stun.ice_servers": [...serverStunServers],
      "client.update_policy": { ...serverClientUpdate },
    };
  }
  return {
    "admission.policy_mode": dirtyKeys.has("admission.policy_mode")
      ? current["admission.policy_mode"]
      : server["admission.policy_mode"],
    "admission.default_device_status": dirtyKeys.has(
      "admission.default_device_status",
    )
      ? current["admission.default_device_status"]
      : server["admission.default_device_status"],
    "audit.retention_days": dirtyKeys.has("audit.retention_days")
      ? current["audit.retention_days"]
      : server["audit.retention_days"],
    "auth.password_policy": dirtyKeys.has("auth.password_policy")
      ? current["auth.password_policy"]
      : { ...server["auth.password_policy"] },
    "auth.session_policy": dirtyKeys.has("auth.session_policy")
      ? { ...current["auth.session_policy"] }
      : { ...serverSessionPolicy },
    "stun.mode": dirtyKeys.has("stun.mode")
      ? current["stun.mode"]
      : serverStunMode,
    "stun.ice_servers": dirtyKeys.has("stun.ice_servers")
      ? [...current["stun.ice_servers"]]
      : [...serverStunServers],
    "client.update_policy": dirtyKeys.has("client.update_policy")
      ? { ...current["client.update_policy"] }
      : { ...serverClientUpdate },
  };
}

function settingValuesEqual<K extends SettingKey>(
  key: K,
  a: SettingsDraft[K],
  b: SettingsDraft[K],
): boolean {
  if (key === "auth.password_policy") {
    const pa = a as PasswordPolicy;
    const pb = b as PasswordPolicy;
    return (
      pa.min_length === pb.min_length &&
      pa.max_length === pb.max_length &&
      pa.min_char_classes === pb.min_char_classes &&
      pa.forbid_username === pb.forbid_username &&
      pa.reject_common_passwords === pb.reject_common_passwords
    );
  }
  if (key === "auth.session_policy") {
    const sa = a as AdminSessionPolicy;
    const sb = b as AdminSessionPolicy;
    return (
      sa.idle_timeout_minutes === sb.idle_timeout_minutes &&
      sa.max_session_hours === sb.max_session_hours &&
      sa.persistent_cookie === sb.persistent_cookie
    );
  }
  if (key === "stun.ice_servers") {
    const arrA = a as string[];
    const arrB = b as string[];
    if (arrA.length !== arrB.length) return false;
    for (let i = 0; i < arrA.length; i++) {
      if (arrA[i] !== arrB[i]) return false;
    }
    return true;
  }
  if (key === "client.update_policy") {
    const ca = a as ClientUpdatePolicy;
    const cb = b as ClientUpdatePolicy;
    return (
      ca.enabled === cb.enabled &&
      ca.target_version === cb.target_version &&
      ca.mirror_base_url === cb.mirror_base_url &&
      ca.software_update_url === cb.software_update_url &&
      ca.min_client_version === cb.min_client_version &&
      ca.auto_sync_target_version === cb.auto_sync_target_version &&
      ca.auto_align_min_client_version === cb.auto_align_min_client_version &&
      ca.sync_interval_minutes === cb.sync_interval_minutes
    );
  }
  return a === b;
}

/**
 * Reconciles a PATCH response against live form state (R07):
 * - Keys NOT included in `submittedPatch` (edited while the save was in flight) stay dirty.
 * - Keys included in `submittedPatch` whose live draft value changed again during the save stay dirty.
 * - Only keys submitted AND still unchanged are cleared and refreshed from the server response.
 */
export function reconcileSavedSettings(
  server: SettingsDraft,
  current: SettingsDraft | null,
  dirtyKeys: ReadonlySet<SettingKey>,
  submittedPatch: SettingsPatchPayload,
): { draft: SettingsDraft; dirtyKeys: Set<SettingKey> } {
  const remainingDirty = new Set<SettingKey>();
  if (current) {
    for (const key of dirtyKeys) {
      if (!(key in submittedPatch)) {
        remainingDirty.add(key);
        continue;
      }
      const submittedVal = submittedPatch[key];
      if (
        submittedVal === undefined ||
        !settingValuesEqual(
          key,
          current[key],
          submittedVal as SettingsDraft[typeof key],
        )
      ) {
        remainingDirty.add(key);
      }
    }
  }
  const nextDraft = mergeServerSettingsIntoDraft(
    server,
    current,
    remainingDirty,
  );
  return { draft: nextDraft, dirtyKeys: remainingDirty };
}

/**
 * Reconciles a saved `auth.password_policy` PATCH response against live form state (A02):
 * - Preserves any policy field modified while the PATCH was in flight (`current[k] !== submitted[k]`).
 * - Clears `dirty` ONLY when every field in `current` still matches `submitted`.
 */
export function reconcileSavedPasswordPolicy(
  server: PasswordPolicy,
  current: PasswordPolicy | null,
  submitted: PasswordPolicy,
): { draft: PasswordPolicy; dirty: boolean } {
  if (!current) {
    return { draft: { ...server }, dirty: false };
  }
  const merged: PasswordPolicy = {
    min_length:
      current.min_length !== submitted.min_length
        ? current.min_length
        : server.min_length,
    max_length:
      current.max_length !== submitted.max_length
        ? current.max_length
        : server.max_length,
    min_char_classes:
      current.min_char_classes !== submitted.min_char_classes
        ? current.min_char_classes
        : server.min_char_classes,
    forbid_username:
      current.forbid_username !== submitted.forbid_username
        ? current.forbid_username
        : server.forbid_username,
    reject_common_passwords:
      current.reject_common_passwords !== submitted.reject_common_passwords
        ? current.reject_common_passwords
        : server.reject_common_passwords,
  };
  const dirty =
    current.min_length !== submitted.min_length ||
    current.max_length !== submitted.max_length ||
    current.min_char_classes !== submitted.min_char_classes ||
    current.forbid_username !== submitted.forbid_username ||
    current.reject_common_passwords !== submitted.reject_common_passwords;
  return { draft: merged, dirty };
}
