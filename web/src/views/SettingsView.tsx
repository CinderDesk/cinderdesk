import { useEffect, useRef, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Clock,
  Download,
  Radio,
  RefreshCw,
  Settings,
  Shield,
  SlidersHorizontal,
} from "lucide-react";
import OidcProvidersPanel from "../components/OidcProvidersPanel";
import { useI18n } from "../i18n";
import {
  type AdminSessionPolicy,
  type AdmissionPolicyMode,
  ApiError,
  type ClientUpdatePolicy,
  type DefaultDeviceStatus,
  type StunMode,
  adminApi,
} from "../lib/api";
import {
  DEFAULT_ADMIN_SESSION_POLICY,
  DEFAULT_CLIENT_UPDATE_POLICY,
  buildDirtySettingsPatch,
  mergeServerSettingsIntoDraft,
  reconcileSavedSettings,
  type SettingKey,
  type SettingsDraft,
  type SettingsPatchPayload,
} from "../lib/settingsPatch";
import { useAuthStore } from "../store/auth";

function parseIceServerLines(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\r\n,]+/)) {
    const trimmed = part.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function toDraft(data: {
  "admission.policy_mode": AdmissionPolicyMode;
  "admission.default_device_status": DefaultDeviceStatus;
  "audit.retention_days": number | null;
  "auth.password_policy": SettingsDraft["auth.password_policy"];
  "auth.session_policy"?: AdminSessionPolicy;
  "stun.mode"?: StunMode;
  "stun.ice_servers"?: string[];
  "client.update_policy"?: ClientUpdatePolicy;
}): SettingsDraft {
  return {
    "admission.policy_mode": data["admission.policy_mode"],
    "admission.default_device_status": data["admission.default_device_status"],
    "audit.retention_days": data["audit.retention_days"] ?? 0,
    "auth.password_policy": data["auth.password_policy"],
    "auth.session_policy": data["auth.session_policy"]
      ? { ...data["auth.session_policy"] }
      : { ...DEFAULT_ADMIN_SESSION_POLICY },
    "stun.mode": data["stun.mode"] ?? "builtin",
    "stun.ice_servers": data["stun.ice_servers"] ?? [],
    "client.update_policy": data["client.update_policy"]
      ? {
          ...DEFAULT_CLIENT_UPDATE_POLICY,
          ...data["client.update_policy"],
        }
      : { ...DEFAULT_CLIENT_UPDATE_POLICY },
  };
}

export default function SettingsView() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";

  const settingsQuery = useQuery({
    queryKey: ["settings", userId],
    queryFn: () => adminApi.getSettings(),
    enabled: user?.role === "admin",
  });

  const releaseStatusQuery = useQuery({
    queryKey: ["client-release-status", userId],
    queryFn: () => adminApi.getClientReleaseStatus(),
    enabled: user?.role === "admin",
    refetchInterval: 30_000,
  });

  // F07 + R07: Never hydrate form with hardcoded fallback defaults before server data arrives,
  // track per-key dirty state so PATCH only sends modified keys, and reconcile in-flight edits
  // against the exact submitted patch snapshot so edits during save are never lost.
  const [draft, setDraft] = useState<SettingsDraft | null>(null);
  const [stunServersText, setStunServersText] = useState<string>("");
  const [dirtyKeys, setDirtyKeys] = useState<Set<SettingKey>>(() => new Set());
  const draftRef = useRef<SettingsDraft | null>(null);
  const dirtyKeysRef = useRef<Set<SettingKey>>(new Set());
  const [message, setMessage] = useState<{
    kind: "ok" | "err";
    text: string;
  } | null>(null);
  const [probeMsg, setProbeMsg] = useState<{
    kind: "ok" | "err";
    text: string;
  } | null>(null);

  useEffect(() => {
    draftRef.current = draft;
  }, [draft]);

  useEffect(() => {
    dirtyKeysRef.current = dirtyKeys;
  }, [dirtyKeys]);

  useEffect(() => {
    const data = settingsQuery.data;
    if (!data) return;
    const serverDraft = toDraft(data);
    setDraft((prev) => {
      const next = mergeServerSettingsIntoDraft(serverDraft, prev, dirtyKeys);
      draftRef.current = next;
      return next;
    });
    if (!dirtyKeys.has("stun.ice_servers")) {
      setStunServersText(serverDraft["stun.ice_servers"].join("\n"));
    }
  }, [settingsQuery.data, dirtyKeys]);

  const markDirty = <K extends SettingKey>(key: K, value: SettingsDraft[K]) => {
    setMessage(null);
    setDraft((prev) => {
      const next = prev ? { ...prev, [key]: value } : prev;
      draftRef.current = next;
      return next;
    });
    setDirtyKeys((prev) => {
      if (prev.has(key)) return prev;
      const next = new Set(prev);
      next.add(key);
      dirtyKeysRef.current = next;
      return next;
    });
  };

  const saveMut = useMutation({
    mutationFn: (submittedPatch: SettingsPatchPayload) => {
      if (Object.keys(submittedPatch).length === 0) {
        return Promise.reject(new Error(t("settings.noChanges")));
      }
      return adminApi.patchSettings(submittedPatch);
    },
    onSuccess: (updated, submittedPatch) => {
      // N03: Synchronously seed the query cache with the saved response BEFORE clearing
      // dirtyKeys so the merge effect never reverts visible inputs to pre-save cache data.
      queryClient.setQueryData(["settings", userId], updated);
      const reconciled = reconcileSavedSettings(
        toDraft(updated),
        draftRef.current,
        dirtyKeysRef.current,
        submittedPatch,
      );
      draftRef.current = reconciled.draft;
      dirtyKeysRef.current = reconciled.dirtyKeys;
      setDirtyKeys(reconciled.dirtyKeys);
      setDraft(reconciled.draft);
      if (!reconciled.dirtyKeys.has("stun.ice_servers")) {
        setStunServersText(reconciled.draft["stun.ice_servers"].join("\n"));
      }
      setMessage({
        kind: "ok",
        text:
          reconciled.dirtyKeys.size > 0
            ? t("settings.savedMoreEdits")
            : t("settings.savedAll"),
      });
      void queryClient.invalidateQueries({ queryKey: ["settings", userId] });
      void queryClient.invalidateQueries({
        queryKey: ["client-release-status", userId],
      });
      void queryClient.invalidateQueries({ queryKey: ["setup"] });
      void queryClient.invalidateQueries({
        queryKey: ["public-client-releases"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["auth-password-policy"],
      });
    },
    onError: (err) => {
      setMessage({
        kind: "err",
        text: err instanceof ApiError ? err.message : t("settings.saveFailed"),
      });
    },
  });

  const syncNowMut = useMutation({
    mutationFn: () => adminApi.syncClientReleaseMirror(),
    onSuccess: (status) => {
      queryClient.setQueryData(["client-release-status", userId], status);
      void queryClient.invalidateQueries({
        queryKey: ["public-client-releases"],
      });
      setProbeMsg({
        kind: "ok",
        text: t("settings.clientUpdateSyncNowOk", {
          version: status.mirror_sync.latest_version ?? "—",
          count: status.mirror_sync.asset_count,
        }),
      });
    },
    onError: (err) => {
      setProbeMsg({
        kind: "err",
        text:
          err instanceof ApiError
            ? err.message
            : t("settings.clientUpdateProbeFailed"),
      });
    },
  });

  const probeMut = useMutation({
    mutationFn: (mirrorBaseUrl: string) =>
      adminApi.probeClientReleaseMirror(mirrorBaseUrl.trim()),
    onSuccess: (res) => {
      setProbeMsg({
        kind: "ok",
        text: t("settings.clientUpdateProbeOk", {
          version: res.manifest.version,
          count: res.manifest.assets.length,
        }),
      });
      if (draftRef.current && res.manifest.version) {
        markDirty("client.update_policy", {
          ...draftRef.current["client.update_policy"],
          target_version: res.manifest.version,
        });
      }
    },
    onError: (err) => {
      setProbeMsg({
        kind: "err",
        text:
          err instanceof ApiError
            ? err.message
            : t("settings.clientUpdateProbeFailed"),
      });
    },
  });

  if (user?.role !== "admin") {
    return (
      <div className="cinder-surface mx-auto max-w-3xl rounded-xl p-10 text-center text-sm text-rose-500">
        {t("settings.noPermission")}
      </div>
    );
  }

  const retentionDays = draft?.["audit.retention_days"] ?? 0;
  const retentionValid =
    !dirtyKeys.has("audit.retention_days") ||
    (Number.isInteger(retentionDays) &&
      retentionDays >= 0 &&
      retentionDays <= 3650);

  const stunMode = draft?.["stun.mode"] ?? "builtin";
  const stunCustomValid =
    stunMode !== "custom" || (draft?.["stun.ice_servers"].length ?? 0) > 0;

  const sessionPolicy =
    draft?.["auth.session_policy"] ?? DEFAULT_ADMIN_SESSION_POLICY;
  const sessionPolicyValid =
    !dirtyKeys.has("auth.session_policy") ||
    (Number.isInteger(sessionPolicy.idle_timeout_minutes) &&
      sessionPolicy.idle_timeout_minutes >= 15 &&
      sessionPolicy.idle_timeout_minutes <= 10080 &&
      Number.isInteger(sessionPolicy.max_session_hours) &&
      sessionPolicy.max_session_hours >= 1 &&
      sessionPolicy.max_session_hours <= 720 &&
      sessionPolicy.idle_timeout_minutes <=
        sessionPolicy.max_session_hours * 60);

  const clientUpdate =
    draft?.["client.update_policy"] ?? DEFAULT_CLIENT_UPDATE_POLICY;
  const releaseStatus = releaseStatusQuery.data;
  const effectiveTargetPreview =
    (clientUpdate.auto_sync_target_version
      ? releaseStatus?.mirror_sync.latest_version
      : null) ||
    clientUpdate.target_version.trim() ||
    "";
  const effectiveUpdatePreview =
    clientUpdate.enabled && effectiveTargetPreview
      ? clientUpdate.software_update_url.trim() ||
        `${window.location.origin}/downloads/${effectiveTargetPreview.replace(/^[vV]/, "")}`
      : "";
  const clientSyncIntervalValid =
    !dirtyKeys.has("client.update_policy") ||
    (Number.isInteger(clientUpdate.sync_interval_minutes) &&
      clientUpdate.sync_interval_minutes >= 1 &&
      clientUpdate.sync_interval_minutes <= 1440);
  const clientAutoSyncMirrorValid =
    !dirtyKeys.has("client.update_policy") ||
    !clientUpdate.auto_sync_target_version ||
    clientUpdate.mirror_base_url.trim().length > 0;

  const handleSave = (e: FormEvent) => {
    e.preventDefault();
    setMessage(null);
    if (!draft || dirtyKeys.size === 0) return;
    if (!retentionValid) {
      setMessage({
        kind: "err",
        text: t("settings.retentionInvalid"),
      });
      return;
    }
    if (!stunCustomValid) {
      setMessage({
        kind: "err",
        text: t("settings.stunCustomRequired"),
      });
      return;
    }
    if (!sessionPolicyValid) {
      setMessage({
        kind: "err",
        text: t("settings.sessionInvalid"),
      });
      return;
    }
    const patch = buildDirtySettingsPatch(draft, dirtyKeys);
    saveMut.mutate(patch);
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
          <Settings className="h-5 w-5 text-amber-500" />
          {t("settings.title")}
        </h1>
        <p className="cinder-muted text-xs">{t("settings.subtitle")}</p>
      </div>

      {settingsQuery.isError ? (
        <div
          role="alert"
          className="cinder-surface flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 p-5 text-xs text-rose-600 dark:text-rose-300"
        >
          <span>
            {t("settings.loadFailed", {
              msg:
                settingsQuery.error instanceof ApiError
                  ? settingsQuery.error.message
                  : t("common.networkError"),
            })}
          </span>
          <button
            type="button"
            onClick={() => void settingsQuery.refetch()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 font-medium hover:bg-rose-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("common.retry")}
          </button>
        </div>
      ) : !settingsQuery.isSuccess || !draft ? (
        <div className="cinder-surface cinder-muted rounded-xl p-8 text-center text-xs">
          {t("settings.loading")}
        </div>
      ) : (
        <form onSubmit={handleSave} className="space-y-5">
          {/* Admission Control */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-amber-500" />
              <div>
                <h2 className="text-sm font-semibold">
                  {t("settings.admissionTitle")}
                </h2>
                <p className="cinder-muted text-[11px]">
                  {t("settings.admissionDesc")}
                </p>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="settings-policy-mode"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("fleet.policyMode")}
                </label>
                <select
                  id="settings-policy-mode"
                  value={draft["admission.policy_mode"]}
                  onChange={(e) =>
                    markDirty(
                      "admission.policy_mode",
                      e.target.value as AdmissionPolicyMode,
                    )
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none"
                >
                  <option value="open">{t("settings.policyOpenOpt")}</option>
                  <option value="authenticated_only">
                    {t("settings.policyAuthOpt")}
                  </option>
                  <option value="strict_acl">
                    {t("settings.policyStrictOpt")}
                  </option>
                </select>
              </div>

              <div>
                <label
                  htmlFor="settings-default-status"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.defaultNewDevice")}
                </label>
                <select
                  id="settings-default-status"
                  value={draft["admission.default_device_status"]}
                  onChange={(e) =>
                    markDirty(
                      "admission.default_device_status",
                      e.target.value as DefaultDeviceStatus,
                    )
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none"
                >
                  <option value="approved">
                    {t("settings.defaultApprovedOpt")}
                  </option>
                  <option value="pending">
                    {t("settings.defaultPendingOpt")}
                  </option>
                </select>
              </div>
            </div>
          </div>

          {/* STUN / WebRTC ICE Service */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex items-center gap-2">
              <Radio className="h-4 w-4 text-amber-500" />
              <div>
                <h2 className="text-sm font-semibold">
                  {t("settings.stunTitle")}
                </h2>
                <p className="cinder-muted text-[11px]">
                  {t("settings.stunDesc")}
                </p>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="settings-stun-mode"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.stunModeLabel")}
                </label>
                <select
                  id="settings-stun-mode"
                  value={draft["stun.mode"]}
                  onChange={(e) =>
                    markDirty("stun.mode", e.target.value as StunMode)
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none"
                >
                  <option value="builtin">
                    {t("settings.stunModeBuiltinOpt")}
                  </option>
                  <option value="disabled">
                    {t("settings.stunModeDisabledOpt")}
                  </option>
                  <option value="custom">
                    {t("settings.stunModeCustomOpt")}
                  </option>
                </select>
              </div>
            </div>

            {draft["stun.mode"] !== "disabled" && (
              <div>
                <label
                  htmlFor="settings-stun-servers"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.stunServersLabel")}
                </label>
                <textarea
                  id="settings-stun-servers"
                  rows={3}
                  value={stunServersText}
                  onChange={(e) => {
                    const raw = e.target.value;
                    setStunServersText(raw);
                    markDirty("stun.ice_servers", parseIceServerLines(raw));
                  }}
                  placeholder={t("settings.stunServersPlaceholder")}
                  className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
                />
                <p className="cinder-muted mt-1 text-[11px]">
                  {draft["stun.mode"] === "custom"
                    ? t("settings.stunServersHintCustom")
                    : t("settings.stunServersHintBuiltin")}
                </p>
                {!stunCustomValid && (
                  <p className="mt-1 text-[11px] text-rose-500">
                    {t("settings.stunCustomRequired")}
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Audit Retention */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-amber-500" />
              <div>
                <h2 className="text-sm font-semibold">
                  {t("settings.retentionTitle")}
                </h2>
                <p className="cinder-muted text-[11px]">
                  {t("settings.retentionDesc")}
                </p>
              </div>
            </div>

            <div className="max-w-xs">
              <label
                htmlFor="settings-retention-days"
                className="mb-1 block text-xs font-medium"
              >
                {t("settings.retentionDaysLabel")}
              </label>
              <input
                id="settings-retention-days"
                type="number"
                min={0}
                max={3650}
                step={1}
                value={draft["audit.retention_days"]}
                onChange={(e) =>
                  markDirty("audit.retention_days", Number(e.target.value))
                }
                className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
              />
            </div>
          </div>

          {/* Password Policy */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-amber-500" />
              <div>
                <h2 className="text-sm font-semibold">
                  {t("users.policyTitle")}
                </h2>
                <p className="cinder-muted text-[11px]">
                  {t("users.policyDesc")}
                </p>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="settings-pw-min-length"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("users.minLengthLabel")}
                </label>
                <input
                  id="settings-pw-min-length"
                  type="number"
                  min={8}
                  max={64}
                  value={draft["auth.password_policy"].min_length}
                  onChange={(e) =>
                    markDirty("auth.password_policy", {
                      ...draft["auth.password_policy"],
                      min_length: Number(e.target.value) || 8,
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                />
              </div>

              <div>
                <label
                  htmlFor="settings-pw-min-classes"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("users.minClassesLabel")}
                </label>
                <select
                  id="settings-pw-min-classes"
                  value={draft["auth.password_policy"].min_char_classes}
                  onChange={(e) =>
                    markDirty("auth.password_policy", {
                      ...draft["auth.password_policy"],
                      min_char_classes: Number(e.target.value),
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none"
                >
                  <option value={1}>{t("users.class1")}</option>
                  <option value={2}>{t("users.class2")}</option>
                  <option value={3}>{t("users.class3")}</option>
                  <option value={4}>{t("users.class4")}</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-5 text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={draft["auth.password_policy"].forbid_username}
                  onChange={(e) =>
                    markDirty("auth.password_policy", {
                      ...draft["auth.password_policy"],
                      forbid_username: e.target.checked,
                    })
                  }
                  className="h-3.5 w-3.5 accent-amber-500"
                />
                <span>{t("users.forbidUsername")}</span>
              </label>

              <label className="inline-flex cursor-pointer items-center gap-2">
                <input
                  type="checkbox"
                  checked={
                    draft["auth.password_policy"].reject_common_passwords
                  }
                  onChange={(e) =>
                    markDirty("auth.password_policy", {
                      ...draft["auth.password_policy"],
                      reject_common_passwords: e.target.checked,
                    })
                  }
                  className="h-3.5 w-3.5 accent-amber-500"
                />
                <span>{t("users.rejectCommon")}</span>
              </label>
            </div>
          </div>

          {/* Web Console Session & Cookie Policy */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Clock className="h-4 w-4 text-amber-500" />
              <span>{t("settings.sessionTitle")}</span>
            </div>
            <p className="cinder-muted text-xs">{t("settings.sessionDesc")}</p>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="settings-session-idle"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.sessionIdleLabel")}
                </label>
                <input
                  id="settings-session-idle"
                  type="number"
                  min={15}
                  max={10080}
                  step={1}
                  value={draft["auth.session_policy"].idle_timeout_minutes}
                  onChange={(e) =>
                    markDirty("auth.session_policy", {
                      ...draft["auth.session_policy"],
                      idle_timeout_minutes:
                        e.target.value === "" ? 0 : Number(e.target.value),
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                />
              </div>

              <div>
                <label
                  htmlFor="settings-session-max"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.sessionMaxLabel")}
                </label>
                <input
                  id="settings-session-max"
                  type="number"
                  min={1}
                  max={720}
                  step={1}
                  value={draft["auth.session_policy"].max_session_hours}
                  onChange={(e) =>
                    markDirty("auth.session_policy", {
                      ...draft["auth.session_policy"],
                      max_session_hours:
                        e.target.value === "" ? 0 : Number(e.target.value),
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-xs outline-none focus:border-amber-500"
                />
              </div>
            </div>

            <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
              <input
                id="settings-session-persistent"
                type="checkbox"
                checked={draft["auth.session_policy"].persistent_cookie}
                onChange={(e) =>
                  markDirty("auth.session_policy", {
                    ...draft["auth.session_policy"],
                    persistent_cookie: e.target.checked,
                  })
                }
                className="h-3.5 w-3.5 accent-amber-500"
              />
              <span>{t("settings.sessionPersistentLabel")}</span>
            </label>

            {!sessionPolicyValid && (
              <p className="text-xs text-rose-500">
                {t("settings.sessionInvalid")}
              </p>
            )}
          </div>

          {/* Client Updates & Release Mirror */}
          <div className="cinder-surface space-y-4 rounded-xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Download className="h-4 w-4 text-amber-500" />
                <span>{t("settings.clientUpdateTitle")}</span>
              </div>
              <a
                href="/downloads"
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs font-medium text-amber-500 hover:underline"
              >
                {t("settings.clientUpdateOpenDownloads")} →
              </a>
            </div>
            <p className="cinder-muted text-xs">
              {t("settings.clientUpdateDesc")}
            </p>

            {/* Live Effective Runtime Status */}
            {releaseStatus && (
              <div className="cinder-elevated flex flex-wrap items-center justify-between gap-3 rounded-lg px-3.5 py-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                  <span>
                    <span className="cinder-muted">
                      {t("settings.clientUpdateEffectiveTarget")}:{" "}
                    </span>
                    <span className="font-mono font-semibold">
                      {releaseStatus.effective_target_version
                        ? `v${releaseStatus.effective_target_version}`
                        : "—"}
                    </span>
                  </span>
                  <span>
                    <span className="cinder-muted">
                      {t("settings.clientUpdateEffectiveMin")}:{" "}
                    </span>
                    <span className="font-mono font-semibold text-amber-600 dark:text-amber-300">
                      {releaseStatus.effective_min_client_version
                        ? `v${releaseStatus.effective_min_client_version}`
                        : t("settings.clientUpdateNotEnforced")}
                    </span>
                    {releaseStatus.auto_align_min_client_version && (
                      <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-300">
                        {t("settings.clientUpdateAutoBadge")}
                      </span>
                    )}
                  </span>
                  {releaseStatus.mirror_sync.last_synced_at && (
                    <span className="cinder-muted text-[11px]">
                      {t("settings.clientUpdateLastSynced", {
                        version:
                          releaseStatus.mirror_sync.latest_version ?? "—",
                        count: releaseStatus.mirror_sync.asset_count,
                      })}
                    </span>
                  )}
                </div>
                {clientUpdate.mirror_base_url.trim() && (
                  <button
                    type="button"
                    disabled={syncNowMut.isPending}
                    onClick={() => {
                      setProbeMsg(null);
                      syncNowMut.mutate();
                    }}
                    className="cinder-surface inline-flex shrink-0 items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium hover:border-amber-500/60 disabled:opacity-50"
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${syncNowMut.isPending ? "animate-spin" : ""}`}
                    />
                    {syncNowMut.isPending
                      ? t("settings.clientUpdateSyncing")
                      : t("settings.clientUpdateSyncNowBtn")}
                  </button>
                )}
              </div>
            )}
            {releaseStatus?.mirror_sync.last_error && (
              <p className="text-xs text-rose-500">
                {t("settings.clientUpdateSyncError", {
                  msg: releaseStatus.mirror_sync.last_error,
                })}
              </p>
            )}

            <div className="space-y-2.5">
              <label className="flex cursor-pointer items-start gap-2 text-xs">
                <input
                  id="settings-client-auto-sync"
                  type="checkbox"
                  checked={clientUpdate.auto_sync_target_version}
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      auto_sync_target_version: e.target.checked,
                    })
                  }
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-amber-500"
                />
                <span>{t("settings.clientUpdateAutoSyncLabel")}</span>
              </label>

              <label className="flex cursor-pointer items-start gap-2 text-xs">
                <input
                  id="settings-client-auto-align-min"
                  type="checkbox"
                  checked={clientUpdate.auto_align_min_client_version}
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      auto_align_min_client_version: e.target.checked,
                    })
                  }
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-amber-500"
                />
                <span>{t("settings.clientUpdateAutoAlignMinLabel")}</span>
              </label>

              <label className="flex cursor-pointer items-start gap-2 text-xs">
                <input
                  id="settings-client-update-enabled"
                  type="checkbox"
                  checked={clientUpdate.enabled}
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      enabled: e.target.checked,
                    })
                  }
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-amber-500"
                />
                <span>{t("settings.clientUpdateEnabledLabel")}</span>
              </label>
            </div>

            <div>
              <label
                htmlFor="settings-client-mirror-url"
                className="mb-1 block text-xs font-medium"
              >
                {t("settings.clientUpdateMirrorLabel")}
              </label>
              <div className="flex flex-wrap gap-2">
                <input
                  id="settings-client-mirror-url"
                  type="url"
                  placeholder="https://downloads.example.com/rustdesk"
                  value={clientUpdate.mirror_base_url}
                  onChange={(e) => {
                    setProbeMsg(null);
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      mirror_base_url: e.target.value,
                    });
                  }}
                  className="cinder-elevated min-w-0 flex-1 rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
                />
                <button
                  type="button"
                  disabled={
                    !clientUpdate.mirror_base_url.trim() || probeMut.isPending
                  }
                  onClick={() => {
                    setProbeMsg(null);
                    probeMut.mutate(clientUpdate.mirror_base_url);
                  }}
                  className="cinder-elevated inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium hover:border-amber-500/60 disabled:opacity-50"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${probeMut.isPending ? "animate-spin" : ""}`}
                  />
                  {probeMut.isPending
                    ? t("settings.clientUpdateProbing")
                    : t("settings.clientUpdateProbeBtn")}
                </button>
              </div>
              {probeMsg && (
                <p
                  className={`mt-1.5 text-xs ${
                    probeMsg.kind === "ok"
                      ? "text-emerald-600 dark:text-emerald-300"
                      : "text-rose-500"
                  }`}
                >
                  {probeMsg.text}
                </p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="settings-client-target-version"
                  className="mb-1 block text-xs font-medium"
                >
                  {clientUpdate.auto_sync_target_version
                    ? t("settings.clientUpdateFallbackVersionLabel")
                    : t("settings.clientUpdateTargetVersionLabel")}
                </label>
                <input
                  id="settings-client-target-version"
                  type="text"
                  placeholder="1.5.5"
                  value={clientUpdate.target_version}
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      target_version: e.target.value,
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
                />
              </div>

              <div>
                <label
                  htmlFor="settings-client-min-version"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.clientUpdateMinVersionLabel")}
                </label>
                <input
                  id="settings-client-min-version"
                  type="text"
                  disabled={clientUpdate.auto_align_min_client_version}
                  placeholder={
                    clientUpdate.auto_align_min_client_version
                      ? effectiveTargetPreview
                        ? `Auto (${effectiveTargetPreview})`
                        : t("settings.clientUpdateAutoPlaceholder")
                      : "1.4.0"
                  }
                  value={
                    clientUpdate.auto_align_min_client_version
                      ? effectiveTargetPreview
                      : clientUpdate.min_client_version
                  }
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      min_client_version: e.target.value,
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500 disabled:opacity-60"
                />
                <p className="cinder-muted mt-1 text-[11px]">
                  {t("settings.clientUpdateMinVersionHint")}
                </p>
              </div>

              <div>
                <label
                  htmlFor="settings-client-sync-interval"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("settings.clientUpdateSyncIntervalLabel")}
                </label>
                <input
                  id="settings-client-sync-interval"
                  type="number"
                  min={1}
                  max={1440}
                  step={1}
                  disabled={!clientUpdate.auto_sync_target_version}
                  value={clientUpdate.sync_interval_minutes}
                  onChange={(e) =>
                    markDirty("client.update_policy", {
                      ...clientUpdate,
                      sync_interval_minutes:
                        e.target.value === "" ? 0 : Number(e.target.value),
                    })
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500 disabled:opacity-60"
                />
              </div>
            </div>

            {(!clientSyncIntervalValid || !clientAutoSyncMirrorValid) && (
              <p className="text-xs text-rose-500">
                {!clientAutoSyncMirrorValid
                  ? t("settings.clientUpdateMirrorRequired")
                  : t("settings.clientUpdateIntervalInvalid")}
              </p>
            )}

            <div>
              <label
                htmlFor="settings-client-software-url"
                className="mb-1 block text-xs font-medium"
              >
                {t("settings.clientUpdateOverrideUrlLabel")}
              </label>
              <input
                id="settings-client-software-url"
                type="url"
                placeholder={
                  clientUpdate.target_version.trim()
                    ? `${window.location.origin}/downloads/${clientUpdate.target_version.trim().replace(/^[vV]/, "")}`
                    : `${window.location.origin}/downloads/1.5.5`
                }
                value={clientUpdate.software_update_url}
                onChange={(e) =>
                  markDirty("client.update_policy", {
                    ...clientUpdate,
                    software_update_url: e.target.value,
                  })
                }
                className="cinder-elevated w-full rounded-lg px-3 py-2 font-mono text-xs outline-none focus:border-amber-500"
              />
              {effectiveUpdatePreview && (
                <p className="cinder-muted mt-1 font-mono text-[11px]">
                  {t("settings.clientUpdateEffectivePreview", {
                    url: effectiveUpdatePreview,
                  })}
                </p>
              )}
            </div>
          </div>

          {message && (
            <div
              role={message.kind === "err" ? "alert" : "status"}
              className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
                message.kind === "ok"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300"
              }`}
            >
              {message.kind === "ok" && (
                <CheckCircle2 className="h-4 w-4 shrink-0" />
              )}
              <span>{message.text}</span>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={
                dirtyKeys.size === 0 ||
                !retentionValid ||
                !stunCustomValid ||
                !sessionPolicyValid ||
                !clientSyncIntervalValid ||
                !clientAutoSyncMirrorValid ||
                saveMut.isPending
              }
              className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-50"
            >
              {saveMut.isPending
                ? t("common.saving")
                : t("settings.saveSettings")}
            </button>
          </div>
        </form>
      )}

      {/* OIDC Providers Management */}
      <OidcProvidersPanel />
    </div>
  );
}
