import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowLeft, Copy, Monitor, Save, Trash2 } from "lucide-react";
import UserSearchSelect from "../components/UserSearchSelect";
import { adminApi } from "../lib/api";
import {
  copyToClipboard,
  formatBytes,
  formatDurationMs,
  formatRelativeTime,
} from "../lib/format";
import {
  AdmissionBadge,
  ClientHealthBadge,
  ConnectivityBadge,
} from "../components/StatusBadges";
import { useI18n } from "../i18n";
import { useAuthStore } from "../store/auth";
import { resolveConnectivity, usePresenceStore } from "../store/presence";

export default function DeviceDetailView({
  peerId,
  onBack,
  onConnectBrowser,
}: {
  peerId: string;
  onBack: () => void;
  onConnectBrowser?: (peerId: string) => void;
}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const userId = user?.id ?? "anon";
  const isAdmin = user?.role === "admin";
  const isOpOrAdmin = isAdmin || user?.role === "operator";
  const canDelete = isAdmin;

  const live = usePresenceStore((s) => s.byPeerId[peerId]);
  const freshness = usePresenceStore((s) => s.freshness);
  const connectivity = resolveConnectivity(live, freshness);

  const deviceQuery = useQuery({
    queryKey: ["device", userId, peerId],
    queryFn: () => adminApi.getDevice(peerId),
  });

  const deviceGroupsQuery = useQuery({
    queryKey: ["device-groups", userId],
    queryFn: () => adminApi.listDeviceGroups(),
    enabled: isOpOrAdmin,
  });

  const auditsQuery = useQuery({
    queryKey: ["device-audits", userId, peerId],
    queryFn: () => adminApi.listConnAudits(peerId, 25),
    enabled: isOpOrAdmin,
  });

  const [alias, setAlias] = useState("");
  const [note, setNote] = useState("");
  const [status, setStatus] = useState<"approved" | "pending" | "blocked">(
    "approved",
  );
  const [ownerUserId, setOwnerUserId] = useState("");
  const [deviceGroupId, setDeviceGroupId] = useState("");
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState(false);

  useEffect(() => {
    if (deviceQuery.data) {
      setAlias(deviceQuery.data.alias ?? "");
      setNote(deviceQuery.data.note ?? "");
      setStatus(deviceQuery.data.status);
      setOwnerUserId(deviceQuery.data.owner_user_id ?? "");
      setDeviceGroupId(deviceQuery.data.device_group_id ?? "");
    }
  }, [deviceQuery.data]);

  const effectivePerm =
    deviceQuery.data?.effective_permission ?? (isOpOrAdmin ? "full" : "ro");
  const canEditBasic =
    isOpOrAdmin || effectivePerm === "rw" || effectivePerm === "full";
  const canTogglePendingApproved =
    !isOpOrAdmin &&
    effectivePerm === "full" &&
    deviceQuery.data?.status !== "blocked";

  const updateMut = useMutation({
    mutationFn: (overrideStatus?: "approved" | "pending" | "blocked") => {
      const target = deviceQuery.data;
      const patch: {
        alias?: string | null;
        note?: string | null;
        status?: "approved" | "pending" | "blocked";
        owner_user_id?: string | null;
        device_group_id?: string | null;
        expected_device_id?: string;
        expected_binding_version?: number;
      } = {
        alias: alias.trim() || null,
        note: note.trim() || null,
        expected_device_id: target?.id,
        expected_binding_version: target?.binding_version,
      };
      if (isOpOrAdmin) {
        patch.status = overrideStatus ?? status;
        patch.device_group_id = deviceGroupId || null;
        if (isAdmin) {
          patch.owner_user_id = ownerUserId || null;
        }
      } else if (canTogglePendingApproved) {
        const nextSt = overrideStatus ?? status;
        if (nextSt === "approved" || nextSt === "pending") {
          patch.status = nextSt;
        }
      }
      return adminApi.updateDevice(peerId, patch);
    },
    onSuccess: (updated) => {
      setStatus(updated.status);
      setOwnerUserId(updated.owner_user_id ?? "");
      setDeviceGroupId(updated.device_group_id ?? "");
      setSavedMsg(t("common.saved"));
      void queryClient.invalidateQueries({ queryKey: ["device", userId, peerId] });
      void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
      void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
      window.setTimeout(() => setSavedMsg(null), 2000);
    },
  });

  const deleteMut = useMutation({
    mutationFn: () => {
      const target = deviceQuery.data;
      return adminApi.deleteDevice(peerId, {
        deviceId: target?.id,
        bindingVersion: target?.binding_version,
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["devices", userId] });
      void queryClient.invalidateQueries({ queryKey: ["overview", userId] });
      onBack();
    },
  });

  const handleSave = (e: FormEvent) => {
    e.preventDefault();
    updateMut.mutate(undefined);
  };

  if (deviceQuery.isLoading) {
    return (
      <div className="cinder-muted mx-auto max-w-4xl py-12 text-center text-sm">
        {t("device.loading", { peerId })}
      </div>
    );
  }

  if (deviceQuery.isError || !deviceQuery.data) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          {t("device.backToFleet")}
        </button>
        <div className="cinder-surface rounded-xl p-8 text-center text-sm text-rose-500">
          {t("device.notFound")}
        </div>
      </div>
    );
  }

  const d = deviceQuery.data;
  const effectiveVersion = d.client_version || d.observed_client_version || null;
  const clientHealth = d.client_health ?? "healthy";
  const statusLabel =
    d.status === "approved"
      ? t("badge.approved")
      : d.status === "pending"
        ? t("badge.pending")
        : t("badge.blocked");

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="cinder-elevated inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium hover:border-amber-500/40"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          {t("device.backToFleet")}
        </button>

        <div className="flex flex-wrap items-center gap-2">
          {onConnectBrowser &&
            d.status === "approved" &&
            connectivity === "online" &&
            clientHealth !== "unsupported_version" && (
              <button
                type="button"
                onClick={() => onConnectBrowser(d.peer_id)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-neutral-950 hover:bg-amber-400"
              >
                <Monitor className="h-3.5 w-3.5" />
                {t("device.connectInBrowser")}
              </button>
            )}

          {canDelete && (
            <button
              type="button"
              disabled={deleteMut.isPending}
              onClick={() => {
                if (
                  window.confirm(
                    t("device.confirmDelete", { peerId: d.peer_id }),
                  )
                ) {
                  deleteMut.mutate();
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {t("device.deleteDevice")}
            </button>
          )}
        </div>
      </div>

      {deleteMut.isError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-600 dark:text-rose-400"
        >
          <span>{(deleteMut.error as Error).message}</span>
          <button
            type="button"
            onClick={() => {
              deleteMut.reset();
              void deviceQuery.refetch();
            }}
            className="cinder-elevated rounded-md px-2.5 py-1 text-xs font-medium"
          >
            {t("device.reloadDevice")}
          </button>
        </div>
      )}

      {/* Header Card */}
      <div className="cinder-surface rounded-xl p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold tracking-tight">
              {d.alias || d.ab_alias || d.hostname || d.peer_id}
            </h1>
            <div className="mt-1 flex items-center gap-2">
              <span className="cinder-muted font-mono text-sm">
                {d.peer_id}
              </span>
              <button
                type="button"
                onClick={() => {
                  void copyToClipboard(d.peer_id).then((ok) => {
                    if (ok) {
                      setCopiedId(true);
                      window.setTimeout(() => setCopiedId(false), 1500);
                    }
                  });
                }}
                className="cinder-elevated inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px]"
              >
                <Copy className="h-3 w-3" />
                {copiedId ? t("common.copied") : t("device.copyId")}
              </button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {!isOpOrAdmin && d.effective_permission && (
              <span className="cinder-elevated rounded-full px-2.5 py-0.5 font-mono text-[11px] uppercase">
                ACL: {d.effective_permission}
              </span>
            )}
            <ClientHealthBadge health={clientHealth} />
            <ConnectivityBadge
              state={connectivity}
              stale={freshness !== "live"}
              disconnected={freshness === "disconnected"}
            />
            <AdmissionBadge status={d.status} />
          </div>
        </div>

        {clientHealth !== "healthy" && (
          <div
            role="alert"
            className={`mt-4 flex items-start gap-2.5 rounded-lg border px-3.5 py-3 text-xs ${
              clientHealth === "incomplete_config"
                ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                : "border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200"
            }`}
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="space-y-1">
              <div className="font-semibold">
                {clientHealth === "unsupported_version"
                  ? t("device.healthBannerTitleUnsupported")
                  : clientHealth === "key_or_protocol_error"
                    ? t("device.healthBannerTitleKeyError")
                    : t("device.healthBannerTitleIncomplete")}
              </div>
              <p className="leading-relaxed opacity-90">
                {clientHealth === "unsupported_version"
                  ? t("device.healthBannerDescUnsupported", {
                      version: effectiveVersion ?? "?",
                      min: d.client_health_min_version ?? "1.4.1",
                    })
                  : clientHealth === "key_or_protocol_error"
                    ? t("device.healthBannerDescKeyError")
                    : t("device.healthBannerDescIncomplete")}
              </p>
            </div>
          </div>
        )}

        <dl className="cinder-border mt-5 grid grid-cols-2 gap-4 border-t pt-4 text-xs sm:grid-cols-3">
          <div>
            <dt className="cinder-muted">{t("device.hostname")}</dt>
            <dd className="mt-0.5 font-medium">{d.hostname || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.osPlatform")}</dt>
            <dd className="mt-0.5 font-medium">
              {d.os || d.platform || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.osUser")}</dt>
            <dd className="mt-0.5 font-medium">{d.os_username || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.clientVersion")}</dt>
            <dd
              className={`mt-0.5 font-mono ${
                clientHealth === "unsupported_version"
                  ? "font-semibold text-rose-600 dark:text-rose-400"
                  : ""
              }`}
            >
              {effectiveVersion || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.cpuMemory")}</dt>
            <dd className="mt-0.5 font-medium">
              {[d.cpu, d.memory].filter(Boolean).join(" · ") || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.ownerGroup")}</dt>
            <dd className="mt-0.5 font-medium">
              {d.owner_username || t("common.unassigned")} ·{" "}
              {d.device_group_name || t("device.noGroup")}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.signalingIp")}</dt>
            <dd className="mt-0.5 font-mono">
              {live?.last_ip || d.last_ip || "—"}
            </dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.httpIp")}</dt>
            <dd className="mt-0.5 font-mono">{d.http_last_ip || "—"}</dd>
          </div>
          <div>
            <dt className="cinder-muted">{t("device.lastSeen")}</dt>
            <dd className="mt-0.5 font-medium">
              {formatRelativeTime(
                live?.observed_at || d.last_seen_at || d.http_last_seen_at,
                t,
              )}
            </dd>
          </div>
        </dl>
      </div>

      {/* Editable Metadata (Admin / Operator OR Regular User with rw/full permission) */}
      {canEditBasic && (
        <form
          onSubmit={handleSave}
          className="cinder-surface space-y-4 rounded-xl p-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">
              {t("device.managedMetadata")}
            </h2>
            {savedMsg && (
              <span className="text-xs font-medium text-emerald-500">
                {savedMsg}
              </span>
            )}
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <div>
              <label
                htmlFor="dev-alias"
                className="mb-1 block text-xs font-medium"
              >
                {t("device.alias")}
              </label>
              <input
                id="dev-alias"
                type="text"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder={d.ab_alias || t("device.aliasPlaceholder")}
                className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
              />
            </div>

            {(isOpOrAdmin || canTogglePendingApproved) && (
              <div>
                <label
                  htmlFor="dev-status"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("device.admissionStatus")}
                </label>
                <select
                  id="dev-status"
                  value={status}
                  onChange={(e) =>
                    setStatus(
                      e.target.value as "approved" | "pending" | "blocked",
                    )
                  }
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
                >
                  <option value="approved">
                    {t("device.statusApprovedOpt")}
                  </option>
                  <option value="pending">
                    {t("device.statusPendingOpt")}
                  </option>
                  {isOpOrAdmin && (
                    <option value="blocked">
                      {t("device.statusBlockedOpt")}
                    </option>
                  )}
                </select>
              </div>
            )}

            <div>
              <label
                htmlFor="dev-note"
                className="mb-1 block text-xs font-medium"
              >
                {t("device.note")}
              </label>
              <input
                id="dev-note"
                type="text"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder={t("device.notePlaceholder")}
                className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
              />
            </div>

            {isOpOrAdmin && (
              <div>
                <label
                  htmlFor="dev-group"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("device.deviceGroup")}
                </label>
                <select
                  id="dev-group"
                  value={deviceGroupId}
                  onChange={(e) => setDeviceGroupId(e.target.value)}
                  className="cinder-elevated w-full rounded-lg px-3 py-2 text-sm outline-none focus:border-amber-500"
                >
                  <option value="">{t("common.unassigned")}</option>
                  {(deviceGroupsQuery.data?.data ?? []).map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {isAdmin && (
              <div>
                <label
                  htmlFor="dev-owner"
                  className="mb-1 block text-xs font-medium"
                >
                  {t("device.owner")}
                </label>
                <UserSearchSelect
                  id="dev-owner"
                  value={ownerUserId}
                  selectedLabel={
                    deviceQuery.data.owner_username
                      ? `@${deviceQuery.data.owner_username}`
                      : undefined
                  }
                  onChange={setOwnerUserId}
                  emptyOptionLabel={t("common.unassigned")}
                />
              </div>
            )}
          </div>

          {d.status !== "approved" && (isOpOrAdmin || canTogglePendingApproved) && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              <span>{t("device.blockedBanner", { status: statusLabel })}</span>
              <button
                type="button"
                disabled={updateMut.isPending}
                onClick={() => updateMut.mutate("approved")}
                className="rounded-md bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                {t("device.approveNow")}
              </button>
            </div>
          )}

          {updateMut.isError && (
            <p className="text-xs text-rose-500">
              {(updateMut.error as Error).message}
            </p>
          )}
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={updateMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-400 disabled:opacity-60"
            >
              <Save className="h-3.5 w-3.5" />
              {updateMut.isPending
                ? t("common.saving")
                : t("common.saveChanges")}
            </button>
          </div>
        </form>
      )}

      {/* Read-Only Connection Audits for this Device */}
      {isOpOrAdmin && (
        <div className="cinder-surface overflow-hidden rounded-xl">
          <div className="cinder-border border-b px-5 py-3">
            <h2 className="text-sm font-semibold">
              {t("device.recentAudits")}
            </h2>
          </div>
          {auditsQuery.isLoading ? (
            <div className="cinder-muted p-6 text-center text-xs">
              {t("device.loadingAudits")}
            </div>
          ) : !auditsQuery.data || auditsQuery.data.data.length === 0 ? (
            <div className="cinder-muted p-6 text-center text-xs">
              {t("device.noAudits")}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="cinder-elevated cinder-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colSource")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colAction")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colCaller")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colTraffic")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colDuration")}
                    </th>
                    <th className="px-4 py-2 font-medium">
                      {t("device.colWhen")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {auditsQuery.data.data.map((a) => (
                    <tr key={a.id}>
                      <td className="px-4 py-2 font-mono">{a.source}</td>
                      <td className="px-4 py-2">{a.action || "auth"}</td>
                      <td className="px-4 py-2 font-mono">
                        {a.source_peer_id || a.source_ip || "—"}
                      </td>
                      <td className="px-4 py-2 font-mono">
                        {a.bytes_tx != null || a.bytes_rx != null
                          ? `${formatBytes(a.bytes_tx)} / ${formatBytes(a.bytes_rx)}`
                          : "—"}
                      </td>
                      <td className="px-4 py-2">
                        {formatDurationMs(a.duration_ms)}
                      </td>
                      <td className="cinder-muted px-4 py-2">
                        {formatRelativeTime(a.opened_at, t)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
